//! Deterministic, acceptance-free derivation of working intent from a scaffold.
//!
//! This is intentionally separate from `as_built_bootstrap`: derivation emits
//! editable Specification 8 working records, while bootstrap remains the
//! explicitly governed Specification 7.2 import path.

#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::too_many_lines
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use elements_schema::{
    ContentWitness, IntentScope, ObservedElementRecord, ObservedRelationshipRecord,
    ObservedSourceScope, ProjectId, SnapshotWitness, V6Identity, V8_INTENT_ELEMENT_SCHEMA_VERSION,
    V8IntentElement, V8Selector, WorkingIntentLifecycle, v8_content_witness,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    as_built_baseline::{AsBuiltDerivationPolicy, MAX_AS_BUILT_BASELINE_ASSERTIONS},
    change_provider::{CurrentObservationRecord, DEFAULT_V6_OBSERVATIONS},
    working_intent::WorkingIntentWorkspace,
};

pub const AS_BUILT_WORKING_DERIVATION_SCHEMA_VERSION: &str =
    "elements.as-built-working-derivation/1.0";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AsBuiltWorkingDerivationRequest {
    pub schema_version: String,
    pub derivation_id: V6Identity,
    pub policy: AsBuiltDerivationPolicy,
    #[serde(default)]
    pub include_element_kinds: Vec<V6Identity>,
    #[serde(default = "default_max_elements")]
    pub max_elements: usize,
}

fn default_max_elements() -> usize {
    MAX_AS_BUILT_BASELINE_ASSERTIONS
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AsBuiltWorkingOmission {
    pub observed_element_id: String,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AsBuiltWorkingDerivationPlan {
    pub schema_version: &'static str,
    pub record_type: &'static str,
    pub derivation_id: V6Identity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_snapshot: Option<SnapshotWitness>,
    pub source_content_witness: ContentWitness,
    pub policy: AsBuiltDerivationPolicy,
    pub elements: Vec<V8IntentElement>,
    pub omissions: Vec<AsBuiltWorkingOmission>,
    pub reproducible: bool,
    pub plan_digest: ContentWitness,
}

/// Preview a bounded working graph from the repository's current observation
/// role. This reads only the observation artifact and never accepts intent.
pub fn plan_as_built_working_intent(
    repository_root: &Path,
    request: &AsBuiltWorkingDerivationRequest,
) -> Result<AsBuiltWorkingDerivationPlan, MachineError> {
    let path = repository_root.join(DEFAULT_V6_OBSERVATIONS);
    let records = match crate::change_provider::load_current_observation_records(&path) {
        Ok(records) => records,
        Err(error) if error.kind == ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(error),
    };
    let observations = records
        .iter()
        .filter_map(|record| match record {
            CurrentObservationRecord::Element(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let relationships = records
        .iter()
        .filter_map(|record| match record {
            CurrentObservationRecord::Relationship(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    plan_from_observations(&observations, &relationships, request)
}

/// Pure derivation entry point for providers that already hold observations.
pub fn plan_from_observations(
    observations: &[ObservedElementRecord],
    relationships: &[ObservedRelationshipRecord],
    request: &AsBuiltWorkingDerivationRequest,
) -> Result<AsBuiltWorkingDerivationPlan, MachineError> {
    validate_request(request)?;
    let mut sorted = observations.to_vec();
    sorted.sort_by(|left, right| left.id.cmp(&right.id));
    if sorted.windows(2).any(|pair| pair[0].id == pair[1].id) {
        return Err(invalid(
            "as-built working derivation contains duplicate observed element identities",
        ));
    }
    let source_snapshot = sorted.first().map(|element| element.snapshot.clone());
    if sorted
        .iter()
        .any(|element| Some(&element.snapshot) != source_snapshot.as_ref())
    {
        return Err(invalid(
            "as-built working derivation requires one exact observation snapshot",
        ));
    }
    let project_id = sorted
        .first()
        .map(|element| element.applicability.project_id.clone());
    if sorted
        .iter()
        .any(|element| Some(&element.applicability.project_id) != project_id.as_ref())
    {
        return Err(invalid(
            "as-built working observations disagree on project identity",
        ));
    }
    let mut sorted_relationships = relationships.to_vec();
    sorted_relationships.sort_by(|left, right| left.id.cmp(&right.id));
    if sorted_relationships
        .windows(2)
        .any(|pair| pair[0].id == pair[1].id)
    {
        return Err(invalid(
            "as-built working derivation contains duplicate observed relationship identities",
        ));
    }
    let by_id = sorted
        .iter()
        .map(|element| (element.id.clone(), element))
        .collect::<BTreeMap<_, _>>();
    let parent_by_child = containment_parents(
        &by_id,
        &sorted_relationships,
        source_snapshot.as_ref(),
        project_id.as_ref(),
    )?;
    let effective_source_scopes = effective_source_scopes(&by_id, &parent_by_child);
    let mut selected_ids = sorted
        .iter()
        .filter(|element| {
            selected(
                element,
                effective_source_scopes
                    .get(&element.id)
                    .expect("every observation has an effective source scope"),
                request,
            )
        })
        .map(|element| element.id.clone())
        .collect::<BTreeSet<_>>();
    let selected_elements = selected_ids.iter().cloned().collect::<Vec<_>>();
    for selected_id in selected_elements {
        let mut current = selected_id;
        while let Some(parent) = parent_by_child.get(&current) {
            if !selected_ids.insert(parent.clone()) {
                break;
            }
            current = parent.clone();
        }
    }
    let mut omissions = sorted
        .iter()
        .filter(|element| !selected_ids.contains(&element.id))
        .map(|element| AsBuiltWorkingOmission {
            observed_element_id: element.id.to_string(),
            reason: if !request.include_element_kinds.is_empty()
                && !request
                    .include_element_kinds
                    .contains(&element.element_kind)
            {
                "excluded_by_kind"
            } else {
                "excluded_by_scope"
            },
        })
        .collect::<Vec<_>>();
    omissions.sort_by(|left, right| left.observed_element_id.cmp(&right.observed_element_id));
    if selected_ids.len() > request.max_elements {
        return Err(invalid(format!(
            "as-built working derivation selected {} elements, exceeding requested max_elements {}",
            selected_ids.len(),
            request.max_elements
        ))
        .with_detail("selected_count", selected_ids.len().to_string())
        .with_detail("requested_max_elements", request.max_elements.to_string())
        .with_detail(
            "default_max_elements",
            MAX_AS_BUILT_BASELINE_ASSERTIONS.to_string(),
        )
        .with_detail(
            "protocol_max_elements",
            elements_schema::MAX_V8_ELEMENTS.to_string(),
        )
        .with_detail(
            "next_action",
            "narrow_scope_with_path_patterns_or_choose_supported_max_elements",
        ));
    }
    let reproducible = source_snapshot.is_some()
        && selected_ids.iter().all(|id| {
            by_id.get(id).is_some_and(|element| {
                element.element_kind.as_str() == "codebase"
                    || selected_parent(id, &selected_ids, &parent_by_child).is_some()
            })
        });
    let mut elements = Vec::new();
    for id in &selected_ids {
        let observed = by_id.get(id).expect("selected observation exists");
        let current_intent_id = intent_id(observed);
        let parent_id = selected_parent(id, &selected_ids, &parent_by_child)
            .as_ref()
            .and_then(|parent| by_id.get(parent))
            .map(|parent| intent_id(parent));
        let path = observed.semantic_locator.as_ref().and_then(|locator| {
            (!locator.repo_relative_path.is_empty()).then(|| {
                V6Identity::new(locator.repo_relative_path.clone()).expect("locator path identity")
            })
        });
        let language = observed.semantic_locator.as_ref().and_then(|locator| {
            (!locator.language.is_empty()).then(|| {
                V6Identity::new(locator.language.clone()).expect("locator language identity")
            })
        });
        let mut extensions = BTreeMap::new();
        extensions.insert("origin".into(), json!("as_built"));
        extensions.insert("source_observed_element_id".into(), json!(observed.id));
        extensions.insert(
            "source_observed_revision_id".into(),
            json!(observed.revision_id),
        );
        extensions.insert(
            "source_observed_content_witness".into(),
            json!(observed.content_witness),
        );
        extensions.insert(
            "derivation_policy_id".into(),
            json!(request.policy.policy_id),
        );
        extensions.insert(
            "derivation_policy_version".into(),
            json!(request.policy.policy_version),
        );
        extensions.insert(
            "derivation_policy".into(),
            serde_json::to_value(&request.policy).expect("policy serializes"),
        );
        extensions.insert(
            "source_scope_classification".into(),
            source_scope_classification(
                observed,
                effective_source_scopes
                    .get(&observed.id)
                    .expect("selected observation has an effective source scope"),
            ),
        );
        extensions.insert(
            "source_snapshot".into(),
            serde_json::to_value(&observed.snapshot).expect("snapshot serializes"),
        );
        let content = json!({
            "origin": "as_built",
            "observed_element_id": observed.id,
            "observed_content_witness": observed.content_witness,
        });
        let mut element = V8IntentElement {
            schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: current_intent_id.clone(),
            revision_id: V6Identity::new(format!(
                "{current_intent_id}:working:{}",
                observed.revision_id
            ))
            .map_err(|error| invalid(error.to_string()))?,
            content_witness: None,
            lifecycle: WorkingIntentLifecycle::Working,
            project_id: Some(observed.applicability.project_id.clone()),
            parent_id,
            explicit_root: observed.element_kind.as_str() == "codebase",
            kind: observed.element_kind.clone(),
            observed_kind: None,
            name: observed.name.clone(),
            repo_relative_path: path.clone(),
            language: language.clone(),
            selector: Some(V8Selector {
                element_ids: vec![observed.id.clone()],
                element_kinds: vec![observed.element_kind.clone()],
                path_patterns: path.into_iter().collect(),
                languages: language.into_iter().collect(),
                tags: Vec::new(),
            }),
            scope: IntentScope {
                project_id: Some(observed.applicability.project_id.clone()),
                ..IntentScope::default()
            },
            tombstone: false,
            content,
            recorded_at: observed.recorded_at.to_string(),
            extensions,
        };
        element.content_witness = v8_content_witness(&(
            &element.intent_element_id,
            &element.revision_id,
            &element.content,
        ));
        elements.push(element);
    }
    elements.sort_by(|left, right| left.intent_element_id.cmp(&right.intent_element_id));
    let source_content_witness = content_witness(&(sorted, sorted_relationships));
    let mut plan = AsBuiltWorkingDerivationPlan {
        schema_version: AS_BUILT_WORKING_DERIVATION_SCHEMA_VERSION,
        record_type: "as_built_working_derivation",
        derivation_id: request.derivation_id.clone(),
        source_snapshot,
        source_content_witness,
        policy: request.policy.clone(),
        elements,
        omissions,
        reproducible,
        plan_digest: zero_witness(),
    };
    plan.plan_digest = content_witness(&plan_without_digest(&plan));
    Ok(plan)
}

/// Explicitly place a derived plan into operational working state.
pub fn save_as_built_working_intent(
    repository_root: &Path,
    plan: &AsBuiltWorkingDerivationPlan,
) -> Result<crate::working_intent::WorkingIntentSnapshot, MachineError> {
    let mut workspace = WorkingIntentWorkspace::load(repository_root)?;
    workspace.replace_all(plan.elements.clone())
}

fn validate_request(request: &AsBuiltWorkingDerivationRequest) -> Result<(), MachineError> {
    if request.schema_version != AS_BUILT_WORKING_DERIVATION_SCHEMA_VERSION {
        return Err(invalid("unsupported as-built working derivation schema"));
    }
    if request.max_elements == 0 || request.max_elements > elements_schema::MAX_V8_ELEMENTS {
        return Err(invalid(format!(
            "as-built working derivation max_elements {} is outside the supported range 1..={}",
            request.max_elements,
            elements_schema::MAX_V8_ELEMENTS
        ))
        .with_detail("requested_max_elements", request.max_elements.to_string())
        .with_detail(
            "default_max_elements",
            MAX_AS_BUILT_BASELINE_ASSERTIONS.to_string(),
        )
        .with_detail(
            "protocol_max_elements",
            elements_schema::MAX_V8_ELEMENTS.to_string(),
        )
        .with_detail("next_action", "choose_supported_max_elements"));
    }
    let mut kinds = request.include_element_kinds.clone();
    kinds.sort();
    if kinds.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(invalid(
            "as-built working include_element_kinds must be unique",
        ));
    }
    for (dimension, treatment, supported) in [
        (
            "production_sources",
            request.policy.source_scope.production_sources.as_str(),
            &["include", "exclude"][..],
        ),
        (
            "tests",
            request.policy.source_scope.tests.as_str(),
            &["include", "exclude"][..],
        ),
        (
            "generated_code",
            request.policy.source_scope.generated_code.as_str(),
            &["include", "exclude"][..],
        ),
        (
            "third_party_code",
            request.policy.source_scope.third_party_code.as_str(),
            &["include", "exclude"][..],
        ),
        (
            "unsupported_languages",
            request.policy.source_scope.unsupported_languages.as_str(),
            &["include", "exclude", "omit"][..],
        ),
    ] {
        if !supported.contains(&treatment) {
            return Err(invalid(format!(
                "unsupported as-built working source scope treatment {treatment} for {dimension}"
            )));
        }
    }
    for pattern in &request.policy.source_scope.path_patterns {
        glob::Pattern::new(pattern.as_str()).map_err(|error| {
            invalid(format!(
                "invalid as-built working source scope pattern {pattern}: {error}"
            ))
        })?;
    }
    Ok(())
}

fn is_containment_relationship(relationship: &ObservedRelationshipRecord) -> bool {
    matches!(
        relationship.relationship_type_id.as_str(),
        "elements.core/source_contains" | "elements.core/lexically_declares"
    )
}

fn containment_parents(
    elements: &BTreeMap<V6Identity, &ObservedElementRecord>,
    relationships: &[ObservedRelationshipRecord],
    snapshot: Option<&SnapshotWitness>,
    project_id: Option<&ProjectId>,
) -> Result<BTreeMap<V6Identity, V6Identity>, MachineError> {
    let mut parents = BTreeMap::new();
    for relationship in relationships
        .iter()
        .filter(|relationship| is_containment_relationship(relationship))
    {
        if !elements.contains_key(&relationship.source_element_id)
            || !elements.contains_key(&relationship.target_element_id)
        {
            return Err(invalid(format!(
                "as-built containment relationship {} references an unknown observed element",
                relationship.id
            )));
        }
        if Some(&relationship.snapshot) != snapshot {
            return Err(invalid(format!(
                "as-built containment relationship {} disagrees on observation snapshot",
                relationship.id
            )));
        }
        if Some(&relationship.applicability.project_id) != project_id {
            return Err(invalid(format!(
                "as-built containment relationship {} disagrees on project identity",
                relationship.id
            )));
        }
        if relationship.source_element_id == relationship.target_element_id {
            return Err(invalid(format!(
                "as-built containment relationship {} is self-referential",
                relationship.id
            )));
        }
        if elements
            .get(&relationship.target_element_id)
            .is_some_and(|element| element.element_kind.as_str() == "codebase")
        {
            return Err(invalid(format!(
                "observed codebase root {} has a containment parent",
                relationship.target_element_id
            )));
        }
        if parents
            .insert(
                relationship.target_element_id.clone(),
                relationship.source_element_id.clone(),
            )
            .is_some()
        {
            return Err(invalid(format!(
                "observed element {} has multiple containment parents",
                relationship.target_element_id
            )));
        }
    }
    for start in parents.keys() {
        let mut visited = BTreeSet::new();
        let mut current = start;
        while let Some(parent) = parents.get(current) {
            if !visited.insert(current.clone()) {
                return Err(invalid(format!(
                    "observed containment contains a cycle at {start}"
                )));
            }
            current = parent;
        }
    }
    Ok(parents)
}

fn selected_parent(
    child: &V6Identity,
    selected_ids: &BTreeSet<V6Identity>,
    parent_by_child: &BTreeMap<V6Identity, V6Identity>,
) -> Option<V6Identity> {
    let mut current = child;
    while let Some(parent) = parent_by_child.get(current) {
        if selected_ids.contains(parent) {
            return Some(parent.clone());
        }
        current = parent;
    }
    None
}

fn selected(
    element: &ObservedElementRecord,
    classification: &ObservedSourceScope,
    request: &AsBuiltWorkingDerivationRequest,
) -> bool {
    if !request.include_element_kinds.is_empty()
        && !request
            .include_element_kinds
            .contains(&element.element_kind)
        && element.element_kind.as_str() != "codebase"
    {
        return false;
    }
    if element.element_kind.as_str() != "codebase" {
        let scope = &request.policy.source_scope;
        let production = !classification.test
            && !classification.generated_code
            && !classification.third_party_code
            && !classification.unsupported_language;
        if (production && scope.production_sources.as_str() == "exclude")
            || (classification.test && scope.tests.as_str() == "exclude")
            || (classification.generated_code && scope.generated_code.as_str() == "exclude")
            || (classification.third_party_code && scope.third_party_code.as_str() == "exclude")
            || (classification.unsupported_language
                && matches!(scope.unsupported_languages.as_str(), "exclude" | "omit"))
        {
            return false;
        }
    }
    if request.policy.source_scope.path_patterns.is_empty() {
        return true;
    }
    let mut paths = element
        .semantic_locator
        .iter()
        .map(|locator| locator.repo_relative_path.as_str())
        .chain(
            element
                .source_fragments
                .iter()
                .map(|fragment| fragment.repo_relative_path.as_str()),
        );
    paths.any(|path| {
        request
            .policy
            .source_scope
            .path_patterns
            .iter()
            .any(|pattern| {
                glob::Pattern::new(pattern.as_str())
                    .expect("scope patterns validated")
                    .matches(path)
            })
    }) || element.element_kind.as_str() == "codebase"
}

fn effective_source_scopes(
    elements: &BTreeMap<V6Identity, &ObservedElementRecord>,
    parent_by_child: &BTreeMap<V6Identity, V6Identity>,
) -> BTreeMap<V6Identity, ObservedSourceScope> {
    let mut children_by_parent = BTreeMap::<V6Identity, Vec<V6Identity>>::new();
    for (child, parent) in parent_by_child {
        children_by_parent
            .entry(parent.clone())
            .or_default()
            .push(child.clone());
    }
    for children in children_by_parent.values_mut() {
        children.sort();
    }
    let mut scopes = BTreeMap::new();
    for id in elements.keys() {
        classify_observed_scope(
            id,
            elements,
            parent_by_child,
            &children_by_parent,
            &mut scopes,
        );
    }
    scopes
}

fn classify_observed_scope(
    id: &V6Identity,
    elements: &BTreeMap<V6Identity, &ObservedElementRecord>,
    parent_by_child: &BTreeMap<V6Identity, V6Identity>,
    children_by_parent: &BTreeMap<V6Identity, Vec<V6Identity>>,
    scopes: &mut BTreeMap<V6Identity, ObservedSourceScope>,
) -> ObservedSourceScope {
    if let Some(scope) = scopes.get(id) {
        return scope.clone();
    }
    let element = elements.get(id).expect("scope element exists");
    let mut scope = direct_observed_scope(element);
    if scope.is_empty() && element.element_kind.as_str() == "package" {
        let descendant_files = descendant_file_ids(id, elements, children_by_parent);
        let descendant_scopes = descendant_files
            .iter()
            .map(|file_id| {
                classify_observed_scope(
                    file_id,
                    elements,
                    parent_by_child,
                    children_by_parent,
                    scopes,
                )
            })
            .collect::<Vec<_>>();
        if !descendant_scopes.is_empty()
            && descendant_scopes
                .iter()
                .all(|descendant| !descendant.is_empty())
        {
            for descendant in &descendant_scopes {
                merge_source_scope(&mut scope, descendant);
            }
        }
    } else if scope.is_empty()
        && !matches!(element.element_kind.as_str(), "file" | "codebase")
        && let Some(parent) = parent_by_child.get(id)
    {
        scope = classify_observed_scope(
            parent,
            elements,
            parent_by_child,
            children_by_parent,
            scopes,
        );
    }
    scopes.insert(id.clone(), scope.clone());
    scope
}

fn direct_observed_scope(element: &ObservedElementRecord) -> ObservedSourceScope {
    let mut scope = element.source_scope.clone();
    if observed_paths(element).any(path_is_test_fixture) {
        scope.test = true;
    }
    scope
}

fn observed_paths(element: &ObservedElementRecord) -> impl Iterator<Item = &str> {
    element
        .semantic_locator
        .iter()
        .flat_map(|locator| {
            [
                locator.repo_relative_path.as_str(),
                locator.package_path.as_str(),
            ]
        })
        .chain(
            element
                .source_fragments
                .iter()
                .map(|fragment| fragment.repo_relative_path.as_str()),
        )
        .filter(|path| !path.is_empty())
}

fn path_is_test_fixture(path: &str) -> bool {
    path.split('/').any(|part| part == "testdata")
}

fn descendant_file_ids(
    root: &V6Identity,
    elements: &BTreeMap<V6Identity, &ObservedElementRecord>,
    children_by_parent: &BTreeMap<V6Identity, Vec<V6Identity>>,
) -> Vec<V6Identity> {
    let mut pending = children_by_parent.get(root).cloned().unwrap_or_default();
    let mut visited = BTreeSet::new();
    let mut files = Vec::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        let element = elements.get(&id).expect("containment child exists");
        if element.element_kind.as_str() == "file" {
            files.push(id);
        } else if let Some(children) = children_by_parent.get(&id) {
            pending.extend(children.iter().cloned());
        }
    }
    files.sort();
    files
}

fn merge_source_scope(target: &mut ObservedSourceScope, source: &ObservedSourceScope) {
    target.test |= source.test;
    target.generated_code |= source.generated_code;
    target.third_party_code |= source.third_party_code;
    target.unsupported_language |= source.unsupported_language;
}

fn source_scope_classification(
    element: &ObservedElementRecord,
    effective: &ObservedSourceScope,
) -> serde_json::Value {
    let populations = [
        (effective.test, "test"),
        (effective.generated_code, "generated_code"),
        (effective.third_party_code, "third_party_code"),
        (effective.unsupported_language, "unsupported_language"),
    ]
    .into_iter()
    .filter_map(|(present, population)| present.then_some(population))
    .collect::<Vec<_>>();
    let populations = if populations.is_empty() {
        vec!["production"]
    } else {
        populations
    };
    let reason = if element.element_kind.as_str() == "codebase" {
        "required_codebase_root"
    } else if effective == &element.source_scope {
        if effective.is_empty() {
            "ordinary_production_source"
        } else {
            "observed_source_scope"
        }
    } else if observed_paths(element).any(path_is_test_fixture) {
        "test_fixture_path"
    } else {
        "containment_population"
    };
    json!({
        "populations": populations,
        "reason": reason,
        "observed": element.source_scope,
        "effective": effective,
    })
}

fn intent_id(element: &ObservedElementRecord) -> V6Identity {
    V6Identity::new(format!("intent:as-built:{}", element.id))
        .expect("observed identity produces valid intent identity")
}

fn content_witness<T: Serialize>(value: &T) -> ContentWitness {
    let bytes = serde_json::to_vec(value).expect("derivation content serializes");
    let mut digest = Sha256::new();
    digest.update(b"elements.specification-8.as-built-working/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).expect("derivation witness")
}

fn plan_without_digest(plan: &AsBuiltWorkingDerivationPlan) -> AsBuiltWorkingDerivationPlan {
    let mut copy = plan.clone();
    copy.plan_digest = zero_witness();
    copy
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness")
}
fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_core::{
        V8ObservedState, V8ResolutionOptions,
        intent_view::{IntentViewRequest, RootBindingInput},
        resolve_v8_correspondence,
    };
    use elements_schema::{ObservationCoverage, ObservedSourceScope, V6Record, V8Finding};
    use serde_json::json;
    use tempfile::tempdir;

    fn witness(fill: char) -> String {
        format!("sha256:{}", fill.to_string().repeat(64))
    }

    fn request() -> AsBuiltWorkingDerivationRequest {
        serde_json::from_value(json!({
            "schema_version": "elements.as-built-working-derivation/1.0",
            "derivation_id": "derivation:test",
            "policy": {
                "policy_id": "policy:as-built",
                "policy_version": "policy:as-built:1",
                "source_scope": {
                    "scope_id": "scope:source",
                    "production_sources": "include",
                    "tests": "exclude",
                    "generated_code": "exclude",
                    "third_party_code": "exclude",
                    "unsupported_languages": "omit"
                }
            }
        }))
        .unwrap()
    }

    fn observation() -> ObservedElementRecord {
        serde_json::from_value(json!({
            "schema_version": "elements.graph/2.0",
            "record_type": "observed_element",
            "id": "observed:codebase",
            "revision_id": "observed-revision:codebase:1",
            "element_kind": "codebase",
            "name": "repository",
            "content_witness": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "snapshot": {
                "snapshot_id": "snapshot:test",
                "content_witness": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "observed_at": "2026-08-18T00:00:00Z",
                "provider_id": "provider:test"
            },
            "applicability": {"project_id": "project:test"},
            "provenance": {"kind": "observed", "actor": "provider:test"},
            "recorded_at": "2026-08-18T00:00:00Z"
        }))
        .unwrap()
    }

    fn observed(id: &str, kind: &str, path: &str, content_fill: char) -> ObservedElementRecord {
        serde_json::from_value(json!({
            "schema_version": "elements.graph/2.0",
            "record_type": "observed_element",
            "id": id,
            "revision_id": format!("observed-revision:{id}:1"),
            "element_kind": kind,
            "name": id,
            "semantic_locator": {
                "repo_relative_path": path,
                "language": "rust"
            },
            "content_witness": witness(content_fill),
            "snapshot": {
                "snapshot_id": "snapshot:test",
                "content_witness": witness('b'),
                "observed_at": "2026-08-18T00:00:00Z",
                "provider_id": "provider:test"
            },
            "applicability": {"project_id": "project:test"},
            "provenance": {"kind": "observed", "actor": "provider:test"},
            "recorded_at": "2026-08-18T00:00:00Z"
        }))
        .unwrap()
    }

    fn classified_observed(
        id: &str,
        path: &str,
        content_fill: char,
        source_scope: ObservedSourceScope,
    ) -> ObservedElementRecord {
        let mut element = observed(id, "file", path, content_fill);
        element.source_scope = source_scope;
        element
    }

    fn relationship(
        id: &str,
        parent: &ObservedElementRecord,
        child: &ObservedElementRecord,
    ) -> ObservedRelationshipRecord {
        serde_json::from_value(json!({
            "schema_version": "elements.graph/2.0",
            "record_type": "observed_relationship",
            "id": id,
            "revision_id": format!("observed-revision:{id}:1"),
            "source_element_id": parent.id,
            "target_element_id": child.id,
            "relationship_type_id": "elements.core/source_contains",
            "content_witness": witness('c'),
            "snapshot": parent.snapshot,
            "applicability": parent.applicability,
            "provenance": {"kind": "observed", "actor": "provider:test"},
            "recorded_at": "2026-08-18T00:00:00Z"
        }))
        .unwrap()
    }

    #[test]
    fn requested_element_bounds_report_the_supported_range_and_next_action() {
        for requested in [0, elements_schema::MAX_V8_ELEMENTS + 1] {
            let mut request = request();
            request.max_elements = requested;
            let error = plan_from_observations(&[], &[], &request).unwrap_err();
            assert_eq!(
                error.details.get("requested_max_elements"),
                Some(&requested.to_string())
            );
            assert_eq!(
                error.details.get("protocol_max_elements"),
                Some(&elements_schema::MAX_V8_ELEMENTS.to_string())
            );
            assert_eq!(
                error.details.get("next_action").map(String::as_str),
                Some("choose_supported_max_elements")
            );
        }
    }

    #[test]
    fn persisted_native_as_built_intent_keeps_one_to_one_observed_identity() {
        let repository = tempdir().unwrap();
        let observations = vec![
            observed("el:codebase-root", "codebase", "", 'a'),
            observed(
                "el:directory-hhplab-j7z92fqbqmck",
                "directory",
                "hhplab",
                'b',
            ),
            observed(
                "el:directory-hhplab-sources",
                "directory",
                "hhplab/sources",
                'c',
            ),
            observed(
                "el:directory-hhplab-sources-census-acs",
                "directory",
                "hhplab/sources/census/acs",
                'd',
            ),
            observed("el:directory-src", "directory", "src", 'e'),
            observed("el:directory-other", "directory", "other", 'f'),
        ];
        let observation_bytes = observations
            .iter()
            .map(|element| {
                serde_json::to_string(&V6Record::ObservedElement(element.clone())).unwrap()
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::create_dir_all(repository.path().join(".elements")).unwrap();
        std::fs::write(
            repository
                .path()
                .join(crate::scaffold::DEFAULT_OBSERVATIONS_OUTPUT),
            format!("{observation_bytes}\n"),
        )
        .unwrap();

        let request = request();
        let plan = plan_as_built_working_intent(repository.path(), &request).unwrap();
        assert_eq!(plan.elements.len(), observations.len());
        assert!(plan.elements.iter().all(|element| {
            element
                .selector
                .as_ref()
                .is_some_and(|selector| selector.element_ids.len() == 1)
        }));
        assert!(
            plan.elements
                .iter()
                .all(|element| elements_schema::validate_v8_intent_element(element).is_valid())
        );
        save_as_built_working_intent(repository.path(), &plan).unwrap();

        let workspace = WorkingIntentWorkspace::load(repository.path()).unwrap();
        let view = workspace
            .view(Vec::new(), &IntentViewRequest::default())
            .unwrap();
        let applicability = observations[0].applicability.clone();
        let planned =
            crate::v8_reconciliation::planned_correspondences_for_view(&view, &applicability);
        let results = planned
            .iter()
            .map(|planned| {
                resolve_v8_correspondence(
                    &view,
                    planned,
                    &V8ObservedState::complete(observations.clone()),
                    &V8ResolutionOptions::default(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();

        assert_eq!(results.len(), observations.len());
        assert!(results.iter().all(|result| {
            result.finding == V8Finding::Matched
                && result.candidates.len() == 1
                && result.observation.candidate_ids.len() == 1
        }));
        let mut resolved_ids = results
            .iter()
            .map(|result| result.candidates[0].element_id.clone())
            .collect::<Vec<_>>();
        resolved_ids.sort();
        let mut observed_ids = observations
            .iter()
            .map(|element| element.id.clone())
            .collect::<Vec<_>>();
        observed_ids.sort();
        assert_eq!(resolved_ids, observed_ids);

        let hhplab = results
            .iter()
            .find(|result| {
                result
                    .intent_element_id
                    .as_str()
                    .ends_with("hhplab-j7z92fqbqmck")
            })
            .unwrap();
        assert_eq!(
            hhplab.candidates[0].element_id.as_str(),
            "el:directory-hhplab-j7z92fqbqmck"
        );
        let hhplab_planned = planned
            .iter()
            .find(|planned| {
                planned
                    .intent_element_id
                    .as_str()
                    .ends_with("hhplab-j7z92fqbqmck")
            })
            .unwrap();
        assert!(elements_schema::validate_v8_planned_correspondence(hhplab_planned).is_valid());
        assert_eq!(
            hhplab_planned
                .match_expectation
                .selector
                .as_ref()
                .unwrap()
                .element_ids,
            vec![V6Identity::new("el:directory-hhplab-j7z92fqbqmck").unwrap()]
        );
        let mut exact_id_only = hhplab_planned.clone();
        exact_id_only.match_expectation.repo_relative_path = None;
        let selector = exact_id_only.match_expectation.selector.as_mut().unwrap();
        selector.path_patterns.clear();
        selector.languages.clear();
        let exact_id_result = resolve_v8_correspondence(
            &view,
            &exact_id_only,
            &V8ObservedState::complete(observations),
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(exact_id_result.finding, V8Finding::Matched);
        assert_eq!(
            exact_id_result.candidates[0].element_id.as_str(),
            "el:directory-hhplab-j7z92fqbqmck"
        );
    }

    #[test]
    fn native_observation_loader_rejects_retained_architecture_records() {
        let repository = tempdir().unwrap();
        let path = repository
            .path()
            .join(crate::scaffold::DEFAULT_OBSERVATIONS_OUTPUT);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            r#"{"schema_version":"elements.intent/6.0","record_type":"planned_architecture_assertion"}"#,
        )
        .unwrap();

        let error = crate::change_provider::load_current_observation_records(&path).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(
            error
                .message
                .contains("not valid in the current observation role")
        );
    }

    #[test]
    fn derivation_is_deterministic_and_only_explicit_save_writes_working_state() {
        let root = tempdir().unwrap();
        let request = request();
        let first = plan_from_observations(&[observation()], &[], &request).unwrap();
        let second = plan_from_observations(&[observation()], &[], &request).unwrap();
        assert_eq!(first, second);
        assert!(first.reproducible);
        assert_eq!(first.elements[0].lifecycle, WorkingIntentLifecycle::Working);
        assert_eq!(first.elements[0].extensions["origin"], json!("as_built"));
        assert!(!root.path().join(".elements/elements.v6.jsonl").exists());
        save_as_built_working_intent(root.path(), &first).unwrap();
        assert!(
            root.path()
                .join(crate::working_intent::DEFAULT_WORKING_INTENT_STORE)
                .exists()
        );
        assert!(!root.path().join(".elements/elements.v6.jsonl").exists());
    }

    #[test]
    fn source_scope_policy_selects_every_advertised_population_and_is_retained() {
        let repository = tempdir().unwrap();
        let root = observed("observed:root", "codebase", "", 'a');
        let production = classified_observed(
            "observed:production",
            "src/lib.rs",
            'c',
            ObservedSourceScope::default(),
        );
        let test = classified_observed(
            "observed:test",
            "tests/lib.rs",
            'd',
            ObservedSourceScope {
                test: true,
                ..ObservedSourceScope::default()
            },
        );
        let generated = classified_observed(
            "observed:generated",
            "generated/schema.rs",
            'e',
            ObservedSourceScope {
                generated_code: true,
                ..ObservedSourceScope::default()
            },
        );
        let third_party = classified_observed(
            "observed:third-party",
            "vendor/library.rs",
            'f',
            ObservedSourceScope {
                third_party_code: true,
                ..ObservedSourceScope::default()
            },
        );
        let unsupported = classified_observed(
            "observed:unsupported",
            "src/component.kt",
            '1',
            ObservedSourceScope {
                unsupported_language: true,
                ..ObservedSourceScope::default()
            },
        );
        let observations = vec![root, production, test, generated, third_party, unsupported];

        let default_plan = plan_from_observations(&observations, &[], &request()).unwrap();
        assert_eq!(
            default_plan
                .elements
                .iter()
                .map(|element| element.extensions["source_observed_element_id"]
                    .as_str()
                    .unwrap())
                .collect::<Vec<_>>(),
            vec!["observed:production", "observed:root"]
        );

        let mut all_sources = request();
        all_sources.policy.source_scope.tests = V6Identity::new("include").unwrap();
        all_sources.policy.source_scope.generated_code = V6Identity::new("include").unwrap();
        all_sources.policy.source_scope.third_party_code = V6Identity::new("include").unwrap();
        all_sources.policy.source_scope.unsupported_languages = V6Identity::new("include").unwrap();
        assert_eq!(
            plan_from_observations(&observations, &[], &all_sources)
                .unwrap()
                .elements
                .len(),
            observations.len()
        );

        all_sources.policy.source_scope.production_sources = V6Identity::new("exclude").unwrap();
        let non_production = plan_from_observations(&observations, &[], &all_sources).unwrap();
        assert_eq!(non_production.elements.len(), observations.len() - 1);
        assert!(non_production.elements.iter().all(|element| {
            element.extensions["source_observed_element_id"] != json!("observed:production")
        }));

        save_as_built_working_intent(repository.path(), &default_plan).unwrap();
        let saved = WorkingIntentWorkspace::load(repository.path())
            .unwrap()
            .elements();
        assert!(saved.iter().all(|element| {
            element.extensions["derivation_policy"]
                == serde_json::to_value(&request().policy).unwrap()
                && element
                    .extensions
                    .contains_key("source_scope_classification")
                && element.extensions.contains_key("source_snapshot")
        }));
    }

    #[test]
    fn production_scope_excludes_testdata_and_packages_with_only_nonproduction_files() {
        let root = observed("observed:root", "codebase", "", 'a');
        let src = observed("observed:src", "directory", "src", 'b');
        let production_package = observed("observed:production-package", "package", "src", 'c');
        let production_file = observed("observed:production-file", "file", "src/lib.rs", 'd');
        let fixtures = observed("observed:fixtures", "directory", "testdata/fixtures", 'e');
        let fixture_package = observed(
            "observed:fixture-package",
            "package",
            "testdata/fixtures/sample",
            'f',
        );
        let fixture_file = observed(
            "observed:fixture-file",
            "file",
            "testdata/fixtures/sample/main.rs",
            '1',
        );
        let release = observed("observed:release", "directory", "release", '2');
        let generated_package = observed("observed:generated-package", "package", "release", '3');
        let generated_file = classified_observed(
            "observed:generated-file",
            "release/schema.rs",
            '4',
            ObservedSourceScope {
                generated_code: true,
                ..ObservedSourceScope::default()
            },
        );
        let relationships = vec![
            relationship("relationship:root-src", &root, &src),
            relationship("relationship:src-package", &src, &production_package),
            relationship(
                "relationship:package-production-file",
                &production_package,
                &production_file,
            ),
            relationship("relationship:root-fixtures", &root, &fixtures),
            relationship("relationship:fixtures-package", &fixtures, &fixture_package),
            relationship(
                "relationship:package-fixture-file",
                &fixture_package,
                &fixture_file,
            ),
            relationship("relationship:root-release", &root, &release),
            relationship("relationship:release-package", &release, &generated_package),
            relationship(
                "relationship:package-generated-file",
                &generated_package,
                &generated_file,
            ),
        ];
        let observations = vec![
            root,
            src,
            production_package,
            production_file,
            fixtures,
            fixture_package,
            fixture_file,
            release,
            generated_package,
            generated_file,
        ];

        let plan = plan_from_observations(&observations, &relationships, &request()).unwrap();
        let selected = plan
            .elements
            .iter()
            .map(|element| {
                element.extensions["source_observed_element_id"]
                    .as_str()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            selected,
            vec![
                "observed:production-file",
                "observed:production-package",
                "observed:release",
                "observed:root",
                "observed:src",
            ]
        );
        assert!(plan.elements.iter().all(|element| {
            let classification = &element.extensions["source_scope_classification"];
            classification["populations"]
                .as_array()
                .is_some_and(|populations| !populations.is_empty())
                && classification["reason"].as_str().is_some()
        }));
        assert_eq!(
            plan.omissions
                .iter()
                .map(|omission| omission.observed_element_id.as_str())
                .collect::<Vec<_>>(),
            vec![
                "observed:fixture-file",
                "observed:fixture-package",
                "observed:fixtures",
                "observed:generated-file",
                "observed:generated-package",
            ]
        );
    }

    #[test]
    fn documented_default_request_excludes_test_observations_end_to_end() {
        let repository = tempdir().unwrap();
        let observations = [
            observed("observed:root", "codebase", "", 'a'),
            observed("observed:production", "file", "src/lib.rs", 'c'),
            classified_observed(
                "observed:test",
                "tests/lib.rs",
                'd',
                ObservedSourceScope {
                    test: true,
                    ..ObservedSourceScope::default()
                },
            ),
        ];
        let observation_bytes = observations
            .iter()
            .map(|element| {
                serde_json::to_string(&V6Record::ObservedElement(element.clone())).unwrap()
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::create_dir_all(repository.path().join(".elements")).unwrap();
        std::fs::write(
            repository
                .path()
                .join(crate::scaffold::DEFAULT_OBSERVATIONS_OUTPUT),
            format!("{observation_bytes}\n"),
        )
        .unwrap();

        let plan = plan_as_built_working_intent(repository.path(), &request()).unwrap();
        assert_eq!(plan.elements.len(), 2);
        assert_eq!(plan.omissions.len(), 1);
        assert_eq!(plan.omissions[0].observed_element_id, "observed:test");
        save_as_built_working_intent(repository.path(), &plan).unwrap();
        assert_eq!(
            WorkingIntentWorkspace::load(repository.path())
                .unwrap()
                .elements()
                .len(),
            2
        );
    }

    #[test]
    fn relationship_order_is_canonical_and_scoped_children_keep_selected_ancestry() {
        let root = observed("observed:root", "codebase", "", 'a');
        let directory = observed("observed:directory", "directory", "src", 'd');
        let file = observed("observed:file", "file", "src/lib.rs", 'e');
        let relationships = vec![
            relationship("relationship:root-directory", &root, &directory),
            relationship("relationship:directory-file", &directory, &file),
        ];
        let mut scoped = request();
        scoped.include_element_kinds = vec![V6Identity::new("file").unwrap()];

        let first = plan_from_observations(
            &[file.clone(), root.clone(), directory.clone()],
            &relationships,
            &scoped,
        )
        .unwrap();
        let second = plan_from_observations(
            &[directory, root, file],
            &relationships.into_iter().rev().collect::<Vec<_>>(),
            &scoped,
        )
        .unwrap();

        assert_eq!(first, second);
        assert!(first.reproducible);
        assert_eq!(first.elements.len(), 3);
        assert_eq!(
            first
                .elements
                .iter()
                .find(|element| element.kind.as_str() == "file")
                .unwrap()
                .parent_id
                .as_ref()
                .unwrap()
                .as_str(),
            "intent:as-built:observed:directory"
        );
    }

    #[test]
    fn path_scope_includes_selected_elements_ancestors_and_reports_population_bound() {
        let root = observed("observed:root", "codebase", "", 'a');
        let source = observed("observed:source", "directory", "src", 'b');
        let file = observed("observed:file", "file", "src/lib.rs", 'c');
        let docs = observed("observed:docs", "directory", "docs", 'd');
        let guide = observed("observed:guide", "file", "docs/guide.md", 'e');
        let relationships = vec![
            relationship("relationship:root-source", &root, &source),
            relationship("relationship:source-file", &source, &file),
            relationship("relationship:root-docs", &root, &docs),
            relationship("relationship:docs-guide", &docs, &guide),
        ];
        let mut scoped = request();
        scoped.policy.source_scope.path_patterns = vec![V6Identity::new("src/*.rs").unwrap()];
        scoped.max_elements = 3;

        let plan = plan_from_observations(
            &[
                root.clone(),
                source.clone(),
                file.clone(),
                docs.clone(),
                guide.clone(),
            ],
            &relationships,
            &scoped,
        )
        .unwrap();
        let source_intent_id = V6Identity::new("intent:as-built:observed:source").unwrap();
        let file_intent = plan
            .elements
            .iter()
            .find(|element| element.kind.as_str() == "file")
            .unwrap();

        assert_eq!(plan.elements.len(), scoped.max_elements);
        assert!(plan.reproducible);
        assert!(plan.elements.iter().any(|element| element.explicit_root));
        assert_eq!(file_intent.parent_id.as_ref(), Some(&source_intent_id));
        assert_eq!(
            plan.omissions
                .iter()
                .map(|omission| omission.observed_element_id.as_str())
                .collect::<Vec<_>>(),
            vec!["observed:docs", "observed:guide"]
        );

        scoped.max_elements = 2;
        let error =
            plan_from_observations(&[root, source, file, docs, guide], &relationships, &scoped)
                .unwrap_err();
        assert_eq!(error.details.get("selected_count"), Some(&"3".to_owned()));
        assert_eq!(
            error.details.get("next_action").map(String::as_str),
            Some("narrow_scope_with_path_patterns_or_choose_supported_max_elements")
        );
    }

    #[test]
    fn incomplete_containment_provenance_is_reported_but_remains_usable() {
        let repository = tempdir().unwrap();
        let root = observed("observed:root", "codebase", "", 'a');
        let file = observed("observed:file", "file", "src/lib.rs", 'e');
        let plan = plan_from_observations(&[root, file], &[], &request()).unwrap();

        assert!(!plan.reproducible);
        assert_eq!(plan.elements.len(), 2);
        assert!(
            plan.elements
                .iter()
                .all(|element| element.extensions.contains_key("source_snapshot"))
        );
        save_as_built_working_intent(repository.path(), &plan).unwrap();
        assert_eq!(
            WorkingIntentWorkspace::load(repository.path())
                .unwrap()
                .elements()
                .len(),
            2
        );
    }

    #[test]
    fn conflicting_observation_provenance_is_rejected() {
        let root = observed("observed:root", "codebase", "", 'a');
        let mut other_snapshot = observed("observed:file", "file", "src/lib.rs", 'e');
        other_snapshot.snapshot.snapshot_id = V6Identity::new("snapshot:other").unwrap();
        let error =
            plan_from_observations(&[root.clone(), other_snapshot], &[], &request()).unwrap_err();
        assert!(error.message.contains("one exact observation snapshot"));

        let first_parent = observed("observed:first", "directory", "src", 'd');
        let second_parent = observed("observed:second", "directory", "other", 'f');
        let child = observed("observed:child", "file", "src/lib.rs", 'e');
        let error = plan_from_observations(
            &[
                root,
                first_parent.clone(),
                second_parent.clone(),
                child.clone(),
            ],
            &[
                relationship("relationship:first-child", &first_parent, &child),
                relationship("relationship:second-child", &second_parent, &child),
            ],
            &request(),
        )
        .unwrap_err();
        assert!(error.message.contains("multiple containment parents"));
    }

    #[test]
    fn invalid_relationship_evidence_is_rejected() {
        let root = observed("observed:root", "codebase", "", 'a');
        let file = observed("observed:file", "file", "src/lib.rs", 'e');
        let elements = [root.clone(), file.clone()];

        let mut wrong_snapshot = relationship("relationship:wrong-snapshot", &root, &file);
        wrong_snapshot.snapshot.snapshot_id = V6Identity::new("snapshot:other").unwrap();
        let mut wrong_project = relationship("relationship:wrong-project", &root, &file);
        wrong_project.applicability.project_id =
            serde_json::from_value(json!("project:other")).unwrap();
        let mut unknown_endpoint = relationship("relationship:unknown-endpoint", &root, &file);
        unknown_endpoint.target_element_id = V6Identity::new("observed:missing").unwrap();

        for (relationship, expected) in [
            (wrong_snapshot, "observation snapshot"),
            (wrong_project, "project identity"),
            (unknown_endpoint, "unknown observed element"),
        ] {
            let error = plan_from_observations(&elements, &[relationship], &request()).unwrap_err();
            assert!(error.message.contains(expected), "{}", error.message);
        }
    }

    #[test]
    fn invalid_scope_pattern_is_rejected_instead_of_silently_omitting_content() {
        let mut invalid_request = request();
        invalid_request.policy.source_scope.path_patterns = vec![V6Identity::new("src/[").unwrap()];
        let error = plan_from_observations(&[observation()], &[], &invalid_request).unwrap_err();
        assert!(
            error
                .message
                .contains("invalid as-built working source scope pattern")
        );
    }

    #[test]
    fn unsupported_scope_treatments_are_rejected() {
        let mut invalid_request = request();
        invalid_request.policy.source_scope.tests = V6Identity::new("ignore").unwrap();
        let error = plan_from_observations(&[observation()], &[], &invalid_request).unwrap_err();
        assert!(
            error
                .message
                .contains("unsupported as-built working source scope treatment ignore for tests")
        );
    }

    #[test]
    fn derived_working_intent_can_be_edited_and_reconciled_without_acceptance() {
        let repository = tempdir().unwrap();
        let root = observed("observed:root", "codebase", "", 'a');
        let file = observed("observed:file", "file", "src/lib.rs", 'e');
        let plan = plan_from_observations(
            &[root.clone(), file.clone()],
            &[relationship("relationship:root-file", &root, &file)],
            &request(),
        )
        .unwrap();
        save_as_built_working_intent(repository.path(), &plan).unwrap();

        let mut workspace = WorkingIntentWorkspace::load(repository.path()).unwrap();
        let mut edited = workspace
            .elements()
            .into_iter()
            .find(|element| element.kind.as_str() == "file")
            .unwrap();
        edited.revision_id = V6Identity::new("intent-revision:edited:1").unwrap();
        edited.repo_relative_path = Some(V6Identity::new("src/renamed.rs").unwrap());
        edited.selector.as_mut().unwrap().path_patterns =
            vec![V6Identity::new("src/renamed.rs").unwrap()];
        edited.content = json!({"origin": "authored_edit"});
        edited.content_witness = v8_content_witness(&(
            &edited.intent_element_id,
            &edited.revision_id,
            &edited.content,
        ));
        workspace.upsert(edited).unwrap();

        let view = workspace
            .view(Vec::new(), &IntentViewRequest::default())
            .unwrap();
        let applicability = root.applicability.clone();
        let report = crate::v8_reconciliation::reconcile_selected_view(
            &view,
            &applicability,
            &V8ObservedState::complete(vec![root, file]),
            &V8ResolutionOptions::default(),
            &crate::v8_reconciliation::V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
        )
        .unwrap();
        assert_eq!(report.batch.counts.total, 2);
        assert!(
            report
                .batch
                .results
                .iter()
                .any(|result| result.finding == V8Finding::Absent)
        );
        assert!(
            !repository
                .path()
                .join(".elements/elements.v6.jsonl")
                .exists()
        );
        assert!(
            !repository
                .path()
                .join(".elements/elements.review-packets.jsonl")
                .exists()
        );
    }

    #[test]
    fn empty_repository_accepts_authored_working_intent_through_the_same_pipeline() {
        let repository = tempdir().unwrap();
        let preview = plan_from_observations(&[], &[], &request()).unwrap();
        assert!(preview.elements.is_empty());
        assert!(!preview.reproducible);
        assert!(!repository.path().join(".elements").exists());

        let mut authored = observed("observed:authored-template", "file", "src/new.rs", 'a');
        authored.id = V6Identity::new("observed:authored-template").unwrap();
        let mut element = plan_from_observations(&[authored], &[], &request())
            .unwrap()
            .elements
            .remove(0);
        element.intent_element_id = V6Identity::new("intent:authored:new-file").unwrap();
        element.revision_id = V6Identity::new("intent-revision:authored:new-file:1").unwrap();
        element.parent_id = None;
        element.extensions.clear();
        element
            .extensions
            .insert("origin".into(), json!("authored"));
        element.content = json!({"origin": "authored"});
        element.content_witness = v8_content_witness(&(
            &element.intent_element_id,
            &element.revision_id,
            &element.content,
        ));
        let mut workspace = WorkingIntentWorkspace::load(repository.path()).unwrap();
        workspace.upsert(element).unwrap();
        let view = workspace
            .view(Vec::new(), &IntentViewRequest::default())
            .unwrap();
        let report = crate::v8_reconciliation::reconcile_selected_view(
            &view,
            &serde_json::from_value(json!({"project_id": "project:test"})).unwrap(),
            &V8ObservedState {
                coverage: ObservationCoverage::Complete,
                greenfield: true,
                ..V8ObservedState::default()
            },
            &V8ResolutionOptions::default(),
            &crate::v8_reconciliation::V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
        )
        .unwrap();
        assert_eq!(report.batch.results[0].finding, V8Finding::NotYetRealized);
    }
}
