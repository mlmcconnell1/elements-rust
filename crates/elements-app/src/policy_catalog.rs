//! Deterministic built-in and repository automation-policy catalog.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    AUTOMATION_MAX_COLLECTION_ITEMS, AUTOMATION_POLICY_SCHEMA_VERSION, AutomationActionClass,
    AutomationActor, AutomationActorKind, AutomationDefinitionLifecycle, AutomationEvidenceKind,
    AutomationGovernanceRecord, AutomationHandling, AutomationImpactMetric,
    AutomationPolicyRevision, AutomationPolicyRule, AutomationPolicyWitness, AutomationProducer,
    AutomationRelationshipVocabularyAuthority, AutomationReviewMode, AutomationReviewTiming,
    AutomationRiskSeverity, AutomationRoleSeparation, AutomationScope, ContentWitness, V6Identity,
    compute_automation_content_witness, encode_automation_governance_record,
    is_canonical_automation_timestamp, validate_automation_governance_records,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

pub const AUTOMATION_POLICY_CATALOG_VERSION: &str = "elements.automation_policy_catalog/1.0";
pub const AUTOMATION_PROFILE_DEFINITION_VERSION: &str =
    "elements.automation_profile_definition/1.0";
pub const DEFAULT_POLICY_PAGE_LIMIT: usize = 50;
pub const MAX_POLICY_PAGE_LIMIT: usize = 128;

const POLICY_RECORD_TYPE: &str = "automation_policy_revision";
const BUILTIN_RECORDED_AT: &str = "2026-07-28T00:00:00Z";
const BUILTIN_CATALOG_ACTOR: &str = "service:elements-builtin-policy-catalog";
const BUILTIN_CATALOG_TOOL: &str = "elements-rust";
const BUILTIN_CATALOG_TOOL_VERSION: &str = "automation-policy-catalog/1.0";

const MANDATORY_EXCEPTION_CODES: &[&str] = &[
    "risk:ambiguity",
    "risk:architecture-constraint",
    "risk:cross-scope",
    "risk:destructive",
    "risk:foreign-authority",
    "risk:incomplete-evidence",
    "risk:large-impact",
    "risk:missing-reversal",
    "risk:policy-exception",
    "risk:prohibited-edge",
    "risk:public-api",
    "risk:public-schema",
    "risk:relationship-vocabulary",
    "risk:security-privacy-data",
    "risk:stale-evidence",
    "risk:unsupported-record",
];

/// Shipped set-and-forget automation profiles.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutomationProfile {
    Solo,
    Collaborative,
    Controlled,
    Segregated,
}

impl AutomationProfile {
    pub const ALL: [Self; 4] = [
        Self::Solo,
        Self::Collaborative,
        Self::Controlled,
        Self::Segregated,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Solo => "solo",
            Self::Collaborative => "collaborative",
            Self::Controlled => "controlled",
            Self::Segregated => "segregated",
        }
    }
}

/// Exact versioned profile expansion retained by the shipped catalog.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AutomationProfileDefinition {
    pub schema_version: String,
    pub profile: AutomationProfile,
    pub profile_id: V6Identity,
    pub revision_id: V6Identity,
    pub revision: u64,
    pub policy: AutomationPolicyWitness,
    pub content_witness: ContentWitness,
}

/// Source channel of a policy history.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOrigin {
    BuiltIn,
    Repository,
}

/// Current policy plus source provenance.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCatalogEntry {
    pub origin: PolicyOrigin,
    pub policy: AutomationPolicyRevision,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPageRequest {
    pub offset: usize,
    pub limit: usize,
}

impl Default for PolicyPageRequest {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: DEFAULT_POLICY_PAGE_LIMIT,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPage {
    pub items: Vec<PolicyCatalogEntry>,
    pub total: usize,
    pub has_more: bool,
}

/// Complete expanded built-in profile response.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExpandedAutomationProfile {
    pub definition: AutomationProfileDefinition,
    pub policy: AutomationPolicyRevision,
    pub catalog_witness: ContentWitness,
}

/// Append-only policy lifecycle mutation request.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyLifecycleChange {
    pub policy_id: V6Identity,
    pub revision_id: V6Identity,
    pub expected_current: AutomationPolicyWitness,
    pub target: AutomationDefinitionLifecycle,
    pub recorded_at: V6Identity,
    pub actor: AutomationActor,
    pub producer: AutomationProducer,
    pub rationale: String,
}

/// Context used for deterministic policy/rule selection.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyResolutionQuery {
    pub project_id: V6Identity,
    pub policy_ids: Vec<V6Identity>,
    #[serde(default)]
    pub expected_revisions: Vec<AutomationPolicyWitness>,
    pub action_class: AutomationActionClass,
    pub scope: AutomationScope,
    pub risk: AutomationRiskSeverity,
    #[serde(default)]
    pub risk_codes: Vec<V6Identity>,
    pub impact: u64,
    pub evidence_age_seconds: u64,
    #[serde(default)]
    pub evidence_kinds: Vec<AutomationEvidenceKind>,
    pub delegation_lifetime_seconds: u64,
    pub relationship_vocabulary_authority: AutomationRelationshipVocabularyAuthority,
    pub reversal_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evaluated_at: Option<V6Identity>,
}

/// Stable fail-closed policy resolution outcomes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyResolutionOutcome {
    Resolved,
    Missing,
    Stale,
    Proposed,
    Deprecated,
    Withdrawn,
    Superseded,
    Expired,
    Indeterminate,
    Inapplicable,
    Conflict,
}

/// One exact matching candidate retained for deterministic review.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyResolutionCandidate {
    pub policy: AutomationPolicyWitness,
    pub rule_id: V6Identity,
    pub precedence: i32,
    pub handling: AutomationHandling,
    pub rule: AutomationPolicyRule,
    /// Exact evidence kinds absent from otherwise applicable non-exception
    /// rules in this same policy. Exception routing preserves these facts.
    pub routed_missing_evidence: Vec<AutomationEvidenceKind>,
}

/// Deterministic policy resolution result.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyResolution {
    pub outcome: PolicyResolutionOutcome,
    pub rationale_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winner: Option<PolicyResolutionCandidate>,
    pub candidates: Vec<PolicyResolutionCandidate>,
    pub catalog_witness: ContentWitness,
}

/// Immutable-history policy catalog. Built-in histories are regenerated from
/// fixed contract bytes; repository histories are append-only additions.
#[derive(Clone, Debug)]
pub struct AutomationPolicyCatalog {
    project_id: V6Identity,
    profiles: BTreeMap<AutomationProfile, AutomationProfileDefinition>,
    policies: BTreeMap<String, Vec<PolicyCatalogEntry>>,
    builtin_ids: BTreeSet<String>,
    catalog_witness: ContentWitness,
}

impl AutomationPolicyCatalog {
    /// Builds the shipped catalog without repository policies.
    ///
    /// # Errors
    ///
    /// Returns an internal contract error if a compiled-in preset is invalid.
    pub fn shipped(project_id: &V6Identity) -> Result<Self, MachineError> {
        Self::with_repository_policies(project_id, Vec::new())
    }

    /// Builds a catalog from immutable shipped policies plus repository-owned
    /// custom revisions.
    ///
    /// # Errors
    ///
    /// Rejects reserved-ID collisions, malformed histories, and invalid
    /// governance witnesses.
    pub fn with_repository_policies(
        project_id: &V6Identity,
        repository: Vec<AutomationPolicyRevision>,
    ) -> Result<Self, MachineError> {
        let mut policies = BTreeMap::<String, Vec<PolicyCatalogEntry>>::new();
        let mut profiles = BTreeMap::new();
        let mut builtin_ids = BTreeSet::new();
        for profile in AutomationProfile::ALL {
            let policy = build_builtin_policy(profile, project_id)?;
            let policy_id = policy.policy_id.to_string();
            let witness = policy_witness(&policy);
            let definition = build_profile_definition(profile, project_id, witness)?;
            builtin_ids.insert(policy_id.clone());
            policies
                .entry(policy_id)
                .or_default()
                .push(PolicyCatalogEntry {
                    origin: PolicyOrigin::BuiltIn,
                    policy,
                });
            profiles.insert(profile, definition);
        }
        for policy in repository {
            if builtin_ids.contains(policy.policy_id.as_str()) {
                return Err(policy_error(
                    ErrorKind::Conflict,
                    "builtin_policy_collision",
                    "repository policy cannot reuse a built-in policy identity",
                )
                .with_detail("policy_id", policy.policy_id.to_string()));
            }
            policies
                .entry(policy.policy_id.to_string())
                .or_default()
                .push(PolicyCatalogEntry {
                    origin: PolicyOrigin::Repository,
                    policy,
                });
        }
        normalize_and_validate_histories(&mut policies)?;
        let catalog_witness = compute_catalog_witness(&profiles, &policies)?;
        Ok(Self {
            project_id: project_id.clone(),
            profiles,
            policies,
            builtin_ids,
            catalog_witness,
        })
    }

    #[must_use]
    pub const fn catalog_witness(&self) -> &ContentWitness {
        &self.catalog_witness
    }

    #[must_use]
    pub const fn project_id(&self) -> &V6Identity {
        &self.project_id
    }

    /// Returns all four profile definitions in stable profile-name order.
    #[must_use]
    pub fn list_profiles(&self) -> Vec<AutomationProfileDefinition> {
        self.profiles.values().cloned().collect()
    }

    /// Returns a complete expanded profile and its exact policy rules.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` only if the compiled catalog is internally
    /// inconsistent.
    pub fn expand_profile(
        &self,
        profile: AutomationProfile,
    ) -> Result<ExpandedAutomationProfile, MachineError> {
        let definition = self.profiles.get(&profile).ok_or_else(|| {
            policy_error(
                ErrorKind::NotFound,
                "missing_profile",
                "automation profile is absent",
            )
        })?;
        let policy = self
            .current(definition.policy.policy_id.as_str())
            .ok_or_else(|| {
                policy_error(
                    ErrorKind::NotFound,
                    "missing_policy",
                    "automation profile policy is absent",
                )
            })?;
        Ok(ExpandedAutomationProfile {
            definition: definition.clone(),
            policy: policy.policy.clone(),
            catalog_witness: self.catalog_witness.clone(),
        })
    }

    /// Lists current policies in stable policy-ID order with hard bounds.
    ///
    /// # Errors
    ///
    /// Rejects a zero or oversized page limit.
    pub fn list(&self, page: PolicyPageRequest) -> Result<PolicyPage, MachineError> {
        validate_page(page)?;
        let all = self
            .policies
            .values()
            .filter_map(|history| history.last().cloned())
            .collect::<Vec<_>>();
        Ok(page_entries(&all, page))
    }

    /// Returns the current exact policy revision.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` for an unknown stable policy identity.
    pub fn show(&self, policy_id: &str) -> Result<PolicyCatalogEntry, MachineError> {
        self.current(policy_id).cloned().ok_or_else(|| {
            policy_error(
                ErrorKind::NotFound,
                "missing_policy",
                "automation policy does not exist",
            )
            .with_detail("policy_id", policy_id)
        })
    }

    #[must_use]
    pub(crate) fn current(&self, policy_id: &str) -> Option<&PolicyCatalogEntry> {
        self.policies
            .get(policy_id)
            .and_then(|history| history.last())
    }

    /// Returns one bounded page of immutable history in ascending revision
    /// order.
    ///
    /// # Errors
    ///
    /// Rejects invalid bounds or an unknown stable policy identity.
    pub fn history_page(
        &self,
        policy_id: &str,
        page: PolicyPageRequest,
    ) -> Result<PolicyPage, MachineError> {
        validate_page(page)?;
        let history = self.policies.get(policy_id).ok_or_else(|| {
            policy_error(
                ErrorKind::NotFound,
                "missing_policy",
                "automation policy does not exist",
            )
            .with_detail("policy_id", policy_id)
        })?;
        Ok(page_entries(history, page))
    }

    /// Adds the first revision of a repository policy without changing any
    /// shipped policy.
    ///
    /// # Errors
    ///
    /// Rejects built-in collisions, existing stable IDs, and invalid records.
    pub fn add_custom(
        &mut self,
        policy: AutomationPolicyRevision,
    ) -> Result<AutomationPolicyWitness, MachineError> {
        let id = policy.policy_id.to_string();
        if self.builtin_ids.contains(&id) {
            return Err(policy_error(
                ErrorKind::Conflict,
                "builtin_policy_immutable",
                "built-in policies cannot be replaced by repository records",
            )
            .with_detail("policy_id", id));
        }
        if self.policies.contains_key(&id) {
            return Err(policy_error(
                ErrorKind::Conflict,
                "policy_already_exists",
                "custom policy identity already exists",
            )
            .with_detail("policy_id", id));
        }
        if policy.revision.revision != 1 {
            return Err(policy_error(
                ErrorKind::InvalidInput,
                "invalid_initial_revision",
                "a new custom policy must begin at revision 1",
            ));
        }
        let witness = policy_witness(&policy);
        let mut prospective = self.policies.clone();
        prospective.entry(id).or_default().push(PolicyCatalogEntry {
            origin: PolicyOrigin::Repository,
            policy,
        });
        normalize_and_validate_histories(&mut prospective)?;
        self.policies = prospective;
        self.catalog_witness = compute_catalog_witness(&self.profiles, &self.policies)?;
        Ok(witness)
    }

    /// Appends a reviewed lifecycle revision using exact current-head CAS.
    ///
    /// # Errors
    ///
    /// Rejects built-in mutation, missing or stale heads, terminal transitions,
    /// revision collisions, and invalid prospective history.
    pub fn transition(
        &mut self,
        request: PolicyLifecycleChange,
    ) -> Result<AutomationPolicyWitness, MachineError> {
        let policy_id = request.policy_id.to_string();
        if self.builtin_ids.contains(&policy_id) {
            return Err(policy_error(
                ErrorKind::Conflict,
                "builtin_policy_immutable",
                "built-in policy histories are immutable",
            )
            .with_detail("policy_id", policy_id));
        }
        let current = self.current(&policy_id).ok_or_else(|| {
            policy_error(
                ErrorKind::NotFound,
                "missing_policy",
                "custom policy does not exist",
            )
            .with_detail("policy_id", policy_id.clone())
        })?;
        let actual = policy_witness(&current.policy);
        if actual != request.expected_current {
            return Err(policy_error(
                ErrorKind::StaleState,
                "stale_policy_revision",
                "policy head changed after review",
            )
            .with_detail("policy_id", policy_id)
            .with_detail(
                "expected_revision_id",
                request.expected_current.revision_id.to_string(),
            )
            .with_detail("actual_revision_id", actual.revision_id.to_string()));
        }
        validate_lifecycle_request_time(&current.policy, &request.recorded_at)?;
        validate_lifecycle_transition(current.policy.lifecycle, request.target)?;
        if self
            .policies
            .values()
            .flatten()
            .any(|entry| entry.policy.revision.revision_id == request.revision_id)
        {
            return Err(policy_error(
                ErrorKind::Conflict,
                "revision_id_collision",
                "policy revision identity already exists",
            ));
        }
        let mut next = current.policy.clone();
        next.revision.revision_id = request.revision_id;
        next.revision.revision += 1;
        next.revision.previous_revision_id = Some(actual.revision_id.clone());
        next.revision.previous_content_witness = Some(actual.content_witness.clone());
        next.revision.recorded_at = request.recorded_at;
        next.revision.recorded_by = request.actor;
        next.revision.producer = request.producer;
        next.revision.content_witness = zero_witness();
        next.lifecycle = request.target;
        next.rationale = request.rationale;
        next.supersedes =
            (request.target == AutomationDefinitionLifecycle::Superseded).then_some(actual.clone());
        let mut record = AutomationGovernanceRecord::Policy(next);
        let witness = compute_automation_content_witness(&record).map_err(|error| {
            policy_error(
                ErrorKind::Internal,
                "witness_failed",
                format!("compute policy witness: {error}"),
            )
        })?;
        let AutomationGovernanceRecord::Policy(next) = &mut record else {
            unreachable!("constructed policy record changed variant");
        };
        next.revision.content_witness = witness;
        let AutomationGovernanceRecord::Policy(next) = record else {
            unreachable!("constructed policy record changed variant");
        };
        let next_witness = policy_witness(&next);
        let mut prospective = self.policies.clone();
        prospective
            .get_mut(request.policy_id.as_str())
            .ok_or_else(|| {
                policy_error(
                    ErrorKind::Internal,
                    "policy_history_disappeared",
                    "validated current policy history was not retained",
                )
            })?
            .push(PolicyCatalogEntry {
                origin: PolicyOrigin::Repository,
                policy: next,
            });
        normalize_and_validate_histories(&mut prospective)?;
        self.policies = prospective;
        self.catalog_witness = compute_catalog_witness(&self.profiles, &self.policies)?;
        Ok(next_witness)
    }

    /// Resolves exact selected policy IDs and one action context without
    /// fallthrough to unspecified policies.
    #[must_use]
    pub fn resolve(&self, query: &PolicyResolutionQuery) -> PolicyResolution {
        let result = self.resolve_inner(query);
        PolicyResolution {
            catalog_witness: self.catalog_witness.clone(),
            ..result
        }
    }

    #[allow(clippy::too_many_lines)]
    fn resolve_inner(&self, query: &PolicyResolutionQuery) -> PolicyResolution {
        if query.project_id != self.project_id {
            return resolution(
                PolicyResolutionOutcome::Inapplicable,
                "policy_catalog_project_mismatch",
                Vec::new(),
                None,
            );
        }
        if query.policy_ids.is_empty() || query.policy_ids.len() > AUTOMATION_MAX_COLLECTION_ITEMS {
            return resolution(
                PolicyResolutionOutcome::Missing,
                "missing_policy_selection",
                Vec::new(),
                None,
            );
        }
        let requested = query
            .policy_ids
            .iter()
            .map(V6Identity::as_str)
            .collect::<BTreeSet<_>>();
        if requested.len() != query.policy_ids.len() {
            return resolution(
                PolicyResolutionOutcome::Conflict,
                "duplicate_policy_selection",
                Vec::new(),
                None,
            );
        }
        let mut current = Vec::new();
        for policy_id in requested {
            let Some(entry) = self.current(policy_id) else {
                return resolution(
                    PolicyResolutionOutcome::Missing,
                    "missing_policy",
                    Vec::new(),
                    None,
                );
            };
            current.push(entry);
        }
        if query.expected_revisions.len() != query.policy_ids.len() {
            return resolution(
                PolicyResolutionOutcome::Stale,
                "incomplete_policy_witness_set",
                Vec::new(),
                None,
            );
        }
        let expected_ids = query
            .expected_revisions
            .iter()
            .map(|expected| expected.policy_id.as_str())
            .collect::<BTreeSet<_>>();
        if expected_ids.len() != query.expected_revisions.len() {
            return resolution(
                PolicyResolutionOutcome::Conflict,
                "duplicate_policy_witness",
                Vec::new(),
                None,
            );
        }
        for expected in &query.expected_revisions {
            let Some(entry) = current
                .iter()
                .find(|entry| entry.policy.policy_id == expected.policy_id)
            else {
                return resolution(
                    PolicyResolutionOutcome::Stale,
                    "unexpected_policy_witness",
                    Vec::new(),
                    None,
                );
            };
            if policy_witness(&entry.policy) != *expected {
                return resolution(
                    PolicyResolutionOutcome::Stale,
                    "stale_policy_witness",
                    Vec::new(),
                    None,
                );
            }
        }
        let lifecycle = current[0].policy.lifecycle;
        if current
            .iter()
            .any(|entry| entry.policy.lifecycle != lifecycle)
        {
            return resolution(
                PolicyResolutionOutcome::Conflict,
                "mixed_policy_lifecycle",
                Vec::new(),
                None,
            );
        }
        match lifecycle {
            AutomationDefinitionLifecycle::Active => {}
            AutomationDefinitionLifecycle::Proposed => {
                return resolution(
                    PolicyResolutionOutcome::Proposed,
                    "policy_proposed",
                    Vec::new(),
                    None,
                );
            }
            AutomationDefinitionLifecycle::Deprecated => {
                return resolution(
                    PolicyResolutionOutcome::Deprecated,
                    "policy_deprecated",
                    Vec::new(),
                    None,
                );
            }
            AutomationDefinitionLifecycle::Withdrawn => {
                return resolution(
                    PolicyResolutionOutcome::Withdrawn,
                    "policy_withdrawn",
                    Vec::new(),
                    None,
                );
            }
            AutomationDefinitionLifecycle::Superseded => {
                return resolution(
                    PolicyResolutionOutcome::Superseded,
                    "policy_superseded",
                    Vec::new(),
                    None,
                );
            }
        }
        if query.evaluated_at.is_none()
            && current.iter().any(|entry| {
                entry.policy.effective_from.is_some() || entry.policy.expires_at.is_some()
            })
        {
            return resolution(
                PolicyResolutionOutcome::Indeterminate,
                "missing_policy_evaluation_time",
                Vec::new(),
                None,
            );
        }
        if let Some(evaluated_at) = &query.evaluated_at {
            if !is_canonical_automation_timestamp(evaluated_at.as_str()) {
                return resolution(
                    PolicyResolutionOutcome::Indeterminate,
                    "invalid_policy_evaluation_time",
                    Vec::new(),
                    None,
                );
            }
            if current.iter().any(|entry| {
                entry
                    .policy
                    .effective_from
                    .as_ref()
                    .is_some_and(|start| evaluated_at < start)
                    || entry
                        .policy
                        .expires_at
                        .as_ref()
                        .is_some_and(|end| evaluated_at >= end)
            }) {
                return resolution(
                    PolicyResolutionOutcome::Expired,
                    "policy_outside_validity",
                    Vec::new(),
                    None,
                );
            }
        }
        let mut candidates = Vec::new();
        for entry in current {
            if !scope_set_matches(&entry.policy.applicability, &query.scope) {
                continue;
            }
            let missing_non_exception_evidence = entry
                .policy
                .rules
                .iter()
                .filter(|rule| !rule.exception_rule && rule_context_matches(rule, query))
                .flat_map(|rule| rule.required_evidence.iter().copied())
                .filter(|required| !query.evidence_kinds.contains(required))
                .map(|kind| (enum_name(kind), kind))
                .collect::<BTreeMap<_, _>>()
                .into_values()
                .collect::<Vec<_>>();
            for rule in &entry.policy.rules {
                if rule_matches(rule, query, &missing_non_exception_evidence) {
                    candidates.push(PolicyResolutionCandidate {
                        policy: policy_witness(&entry.policy),
                        rule_id: rule.rule_id.clone(),
                        precedence: entry.policy.precedence,
                        handling: rule.handling,
                        rule: rule.clone(),
                        routed_missing_evidence: if rule.exception_rule {
                            missing_non_exception_evidence.clone()
                        } else {
                            Vec::new()
                        },
                    });
                }
            }
        }
        candidates.sort_by(|left, right| {
            right
                .precedence
                .cmp(&left.precedence)
                .then_with(|| left.policy.policy_id.cmp(&right.policy.policy_id))
                .then_with(|| left.rule_id.cmp(&right.rule_id))
        });
        let Some(first) = candidates.first().cloned() else {
            return resolution(
                PolicyResolutionOutcome::Inapplicable,
                "no_applicable_policy_rule",
                candidates,
                None,
            );
        };
        let top_count = candidates
            .iter()
            .take_while(|candidate| candidate.precedence == first.precedence)
            .count();
        if top_count != 1 {
            return resolution(
                PolicyResolutionOutcome::Conflict,
                "equal_precedence_policy_or_rule_conflict",
                candidates,
                None,
            );
        }
        resolution(
            PolicyResolutionOutcome::Resolved,
            "resolved_unique_precedence",
            candidates,
            Some(first),
        )
    }
}

fn resolution(
    outcome: PolicyResolutionOutcome,
    rationale_code: &str,
    candidates: Vec<PolicyResolutionCandidate>,
    winner: Option<PolicyResolutionCandidate>,
) -> PolicyResolution {
    PolicyResolution {
        outcome,
        rationale_code: rationale_code.into(),
        winner,
        candidates,
        catalog_witness: zero_witness(),
    }
}

fn validate_page(page: PolicyPageRequest) -> Result<(), MachineError> {
    if page.limit == 0 || page.limit > MAX_POLICY_PAGE_LIMIT {
        return Err(policy_error(
            ErrorKind::InvalidInput,
            "invalid_page_limit",
            format!("policy page limit must be 1..={MAX_POLICY_PAGE_LIMIT}"),
        )
        .with_detail("limit", page.limit.to_string()));
    }
    Ok(())
}

fn page_entries(entries: &[PolicyCatalogEntry], page: PolicyPageRequest) -> PolicyPage {
    let items = entries
        .iter()
        .skip(page.offset)
        .take(page.limit)
        .cloned()
        .collect();
    PolicyPage {
        items,
        total: entries.len(),
        has_more: page.offset.saturating_add(page.limit) < entries.len(),
    }
}

fn rule_context_matches(rule: &AutomationPolicyRule, query: &PolicyResolutionQuery) -> bool {
    rule.action_classes.contains(&query.action_class)
        && scope_set_matches(&rule.scopes, &query.scope)
        && query.relationship_vocabulary_authority <= rule.relationship_vocabulary_authority
}

fn rule_matches(
    rule: &AutomationPolicyRule,
    query: &PolicyResolutionQuery,
    missing_non_exception_evidence: &[AutomationEvidenceKind],
) -> bool {
    if !rule_context_matches(rule, query) {
        return false;
    }
    let mandatory_code = query.risk_codes.iter().any(|code| {
        rule.mandatory_exception_codes
            .iter()
            .any(|mandatory| mandatory == code)
    });
    let missing_required_evidence = rule
        .required_evidence
        .iter()
        .any(|required| !query.evidence_kinds.contains(required));
    let exceeds_limits = query.risk > rule.maximum_risk
        || query.impact > rule.maximum_impact
        || (rule.evidence_max_age_seconds != 0
            && query.evidence_age_seconds > rule.evidence_max_age_seconds)
        || (rule.maximum_delegation_lifetime_seconds != 0
            && query.delegation_lifetime_seconds > rule.maximum_delegation_lifetime_seconds);
    let missing_baseline_evidence = [
        AutomationEvidenceKind::Architecture,
        AutomationEvidenceKind::ChangeContract,
        AutomationEvidenceKind::Delegation,
    ]
    .iter()
    .any(|required| !query.evidence_kinds.contains(required));
    let vocabulary_exception = query.relationship_vocabulary_authority
        != AutomationRelationshipVocabularyAuthority::NotApplicable;
    let reversal_exception = rule.reversal_required && !query.reversal_available;
    let governance_action = matches!(
        query.action_class,
        AutomationActionClass::ProfileSelection
            | AutomationActionClass::PolicyCatalog
            | AutomationActionClass::RelationshipVocabulary
            | AutomationActionClass::Reversal
    );
    if rule.exception_rule {
        mandatory_code
            || exceeds_limits
            || missing_baseline_evidence
            || vocabulary_exception
            || reversal_exception
            || governance_action
            || !missing_non_exception_evidence.is_empty()
    } else {
        !mandatory_code
            && !exceeds_limits
            && !missing_required_evidence
            && !reversal_exception
            && !governance_action
    }
}

fn scope_set_matches(scopes: &[AutomationScope], requested: &AutomationScope) -> bool {
    scopes.iter().any(|scope| scope_matches(scope, requested))
}

fn scope_matches(configured: &AutomationScope, requested: &AutomationScope) -> bool {
    if matches!(
        requested,
        AutomationScope::Path { pattern }
            if !is_normalized_repository_path(pattern.as_str())
    ) {
        return false;
    }
    match (configured, requested) {
        (
            AutomationScope::Path {
                pattern: configured,
            },
            AutomationScope::Path { pattern: requested },
        ) => {
            let requested = requested.as_str();
            configured.as_str() == "**"
                || configured
                    .as_str()
                    .strip_suffix("/**")
                    .filter(|prefix| is_normalized_repository_path(prefix))
                    .is_some_and(|prefix| {
                        requested == prefix
                            || requested
                                .strip_prefix(prefix)
                                .is_some_and(|suffix| suffix.starts_with('/'))
                    })
                || configured.as_str() == requested
        }
        _ => configured == requested || is_any_scope(configured),
    }
}

fn is_normalized_repository_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('*')
        && path
            .split('/')
            .all(|component| !matches!(component, "" | "." | ".."))
}

fn is_any_scope(scope: &AutomationScope) -> bool {
    matches!(
        scope,
        AutomationScope::Canonical {
            selector_type,
            identity,
            ..
        } if selector_type.as_str() == "elements.scope/any" && identity.as_str() == "*"
    )
}

fn validate_lifecycle_transition(
    current: AutomationDefinitionLifecycle,
    target: AutomationDefinitionLifecycle,
) -> Result<(), MachineError> {
    let legal = matches!(
        (current, target),
        (
            AutomationDefinitionLifecycle::Proposed,
            AutomationDefinitionLifecycle::Active | AutomationDefinitionLifecycle::Withdrawn
        ) | (
            AutomationDefinitionLifecycle::Active,
            AutomationDefinitionLifecycle::Deprecated
                | AutomationDefinitionLifecycle::Withdrawn
                | AutomationDefinitionLifecycle::Superseded
        ) | (
            AutomationDefinitionLifecycle::Deprecated,
            AutomationDefinitionLifecycle::Withdrawn | AutomationDefinitionLifecycle::Superseded
        )
    );
    if legal {
        Ok(())
    } else {
        Err(policy_error(
            ErrorKind::Conflict,
            "invalid_policy_transition",
            "policy lifecycle transition is not permitted",
        ))
    }
}

fn validate_lifecycle_request_time(
    current: &AutomationPolicyRevision,
    requested: &V6Identity,
) -> Result<(), MachineError> {
    if !is_canonical_automation_timestamp(requested.as_str()) {
        return Err(policy_error(
            ErrorKind::InvalidInput,
            "invalid_policy_recorded_at",
            "policy lifecycle time must be YYYY-MM-DDTHH:MM:SSZ",
        ));
    }
    if requested <= &current.revision.recorded_at {
        return Err(policy_error(
            ErrorKind::Conflict,
            "non_monotonic_policy_recorded_at",
            "policy lifecycle time must be later than the current revision",
        )
        .with_detail(
            "current_recorded_at",
            current.revision.recorded_at.to_string(),
        )
        .with_detail("requested_recorded_at", requested.to_string()));
    }
    Ok(())
}

fn normalize_and_validate_histories(
    policies: &mut BTreeMap<String, Vec<PolicyCatalogEntry>>,
) -> Result<(), MachineError> {
    for history in policies.values_mut() {
        history.sort_by(|left, right| {
            left.policy
                .revision
                .revision
                .cmp(&right.policy.revision.revision)
                .then_with(|| {
                    left.policy
                        .revision
                        .revision_id
                        .cmp(&right.policy.revision.revision_id)
                })
        });
        if history
            .iter()
            .any(|entry| entry.origin != history[0].origin)
        {
            return Err(policy_error(
                ErrorKind::Conflict,
                "mixed_policy_origin",
                "one policy history cannot mix built-in and repository records",
            ));
        }
        for revisions in history.windows(2) {
            validate_lifecycle_transition(
                revisions[0].policy.lifecycle,
                revisions[1].policy.lifecycle,
            )?;
        }
    }
    let records = policies
        .values()
        .flatten()
        .cloned()
        .map(|entry| AutomationGovernanceRecord::Policy(entry.policy))
        .collect::<Vec<_>>();
    let validation = validate_automation_governance_records(&records);
    if let Some(issue) = validation.issues.first() {
        return Err(policy_error(
            ErrorKind::InvalidInput,
            "invalid_policy_catalog",
            "policy catalog failed governance validation",
        )
        .with_detail("validation_code", enum_name(issue.code))
        .with_detail("field", &issue.field)
        .with_detail("record_id", &issue.record_id)
        .with_detail("issue_count", validation.issues.len().to_string()));
    }
    Ok(())
}

fn build_builtin_policy(
    profile: AutomationProfile,
    project_id: &V6Identity,
) -> Result<AutomationPolicyRevision, MachineError> {
    let project_digest = project_digest(project_id.as_str());
    let policy_id = identity(format!(
        "policy:elements:builtin:{}:{project_digest}",
        profile.as_str()
    ))?;
    let revision_id = identity(format!(
        "policy-revision:elements:builtin:{}:1:{project_digest}",
        profile.as_str()
    ))?;
    let scope = profile_scope(profile, project_id)?;
    let mut policy = AutomationPolicyRevision {
        schema_version: AUTOMATION_POLICY_SCHEMA_VERSION.into(),
        record_type: POLICY_RECORD_TYPE.into(),
        revision: elements_schema::AutomationRevision {
            stable_id: policy_id.clone(),
            revision_id,
            revision: 1,
            previous_revision_id: None,
            previous_content_witness: None,
            recorded_at: identity(BUILTIN_RECORDED_AT)?,
            recorded_by: builtin_actor()?,
            producer: builtin_producer()?,
            content_witness: zero_witness(),
        },
        policy_id,
        name: format!("{} automation profile", profile.as_str()),
        lifecycle: AutomationDefinitionLifecycle::Active,
        applicability: vec![scope.clone()],
        precedence: profile_precedence(profile),
        rules: builtin_rules(profile, scope)?,
        effective_from: Some(identity(BUILTIN_RECORDED_AT)?),
        expires_at: None,
        supersedes: None,
        rationale: format!(
            "Shipped, expanded, versioned {} automation controls",
            profile.as_str()
        ),
    };
    let record = AutomationGovernanceRecord::Policy(policy.clone());
    policy.revision.content_witness =
        compute_automation_content_witness(&record).map_err(|error| {
            policy_error(
                ErrorKind::Internal,
                "builtin_witness_failed",
                format!("compute built-in policy witness: {error}"),
            )
        })?;
    let validation = AutomationGovernanceRecord::Policy(policy.clone()).validate();
    if let Some(issue) = validation.issues.first() {
        return Err(policy_error(
            ErrorKind::Internal,
            "invalid_builtin_policy",
            "compiled-in policy failed validation",
        )
        .with_detail("profile", profile.as_str())
        .with_detail("validation_code", enum_name(issue.code))
        .with_detail("field", &issue.field));
    }
    Ok(policy)
}

#[allow(clippy::too_many_lines)]
fn builtin_rules(
    profile: AutomationProfile,
    scope: AutomationScope,
) -> Result<Vec<AutomationPolicyRule>, MachineError> {
    let (
        routine_handling,
        review_mode,
        review_timing,
        separation,
        self_approval,
        self_application,
        quorum,
        risk,
        impact,
        evidence_age,
        delegation_lifetime,
    ) = match profile {
        AutomationProfile::Solo => (
            AutomationHandling::AutomaticAction,
            AutomationReviewMode::SameActor,
            AutomationReviewTiming::AfterApply,
            AutomationRoleSeparation::None,
            true,
            true,
            0,
            AutomationRiskSeverity::Low,
            256,
            86_400,
            86_400,
        ),
        AutomationProfile::Collaborative => (
            AutomationHandling::Checkpoint,
            AutomationReviewMode::AnyReviewer,
            AutomationReviewTiming::BeforeApply,
            AutomationRoleSeparation::None,
            false,
            true,
            0,
            AutomationRiskSeverity::Low,
            128,
            3_600,
            28_800,
        ),
        AutomationProfile::Controlled => (
            AutomationHandling::HumanDecision,
            AutomationReviewMode::SeparateReviewerAndApplier,
            AutomationReviewTiming::BeforeApply,
            AutomationRoleSeparation::AllRolesDistinct,
            false,
            false,
            0,
            AutomationRiskSeverity::Low,
            64,
            900,
            14_400,
        ),
        AutomationProfile::Segregated => (
            AutomationHandling::HumanDecision,
            AutomationReviewMode::Quorum,
            AutomationReviewTiming::BeforeApply,
            AutomationRoleSeparation::AllRolesDistinct,
            false,
            false,
            2,
            AutomationRiskSeverity::Low,
            16,
            300,
            3_600,
        ),
    };
    let profile_name = profile.as_str();
    let routine = AutomationPolicyRule {
        rule_id: identity(format!("policy-rule:{profile_name}:routine"))?,
        action_classes: vec![
            AutomationActionClass::PlannedArchitecture,
            AutomationActionClass::Correspondence,
            AutomationActionClass::Annotation,
            AutomationActionClass::ArchitectureMutation,
            AutomationActionClass::DecisionReview,
            AutomationActionClass::ReceiptRecording,
        ],
        scopes: vec![scope.clone()],
        handling: routine_handling,
        exception_rule: false,
        self_approval,
        review_mode,
        review_timing,
        role_separation: separation,
        self_application,
        quorum,
        maximum_risk: risk,
        impact_metric: AutomationImpactMetric::AffectedElements,
        maximum_impact: impact,
        evidence_max_age_seconds: evidence_age,
        required_evidence: vec![
            AutomationEvidenceKind::Architecture,
            AutomationEvidenceKind::ChangeContract,
            AutomationEvidenceKind::Delegation,
        ],
        mandatory_exception_codes: mandatory_exception_codes()?,
        reversal_required: true,
        relationship_vocabulary_authority: AutomationRelationshipVocabularyAuthority::NotApplicable,
        maximum_delegation_lifetime_seconds: delegation_lifetime,
    };
    let exception = AutomationPolicyRule {
        rule_id: identity(format!("policy-rule:{profile_name}:mandatory-exception"))?,
        action_classes: vec![
            AutomationActionClass::ProfileSelection,
            AutomationActionClass::PolicyCatalog,
            AutomationActionClass::PlannedArchitecture,
            AutomationActionClass::Correspondence,
            AutomationActionClass::Annotation,
            AutomationActionClass::RelationshipVocabulary,
            AutomationActionClass::ArchitectureMutation,
            AutomationActionClass::DecisionReview,
            AutomationActionClass::ReceiptRecording,
            AutomationActionClass::Reversal,
        ],
        scopes: vec![scope],
        handling: AutomationHandling::HumanDecision,
        exception_rule: true,
        self_approval: false,
        review_mode: if profile == AutomationProfile::Segregated {
            AutomationReviewMode::Quorum
        } else {
            AutomationReviewMode::SeparateReviewerAndApplier
        },
        review_timing: AutomationReviewTiming::BeforeApply,
        role_separation: if profile == AutomationProfile::Solo {
            AutomationRoleSeparation::ReviewerDistinctFromProposer
        } else {
            AutomationRoleSeparation::AllRolesDistinct
        },
        self_application: false,
        quorum: if profile == AutomationProfile::Segregated {
            3
        } else {
            0
        },
        maximum_risk: risk,
        impact_metric: AutomationImpactMetric::AffectedElements,
        maximum_impact: impact,
        evidence_max_age_seconds: evidence_age,
        required_evidence: vec![
            AutomationEvidenceKind::Architecture,
            AutomationEvidenceKind::Policy,
            AutomationEvidenceKind::Delegation,
            AutomationEvidenceKind::Review,
        ],
        mandatory_exception_codes: mandatory_exception_codes()?,
        reversal_required: true,
        relationship_vocabulary_authority:
            AutomationRelationshipVocabularyAuthority::ScopedExtensionNamespaces,
        maximum_delegation_lifetime_seconds: delegation_lifetime,
    };
    Ok(vec![exception, routine])
}

fn profile_scope(
    profile: AutomationProfile,
    project_id: &V6Identity,
) -> Result<AutomationScope, MachineError> {
    Ok(match profile {
        AutomationProfile::Solo => AutomationScope::Canonical {
            selector_type: identity("elements.scope/any")?,
            identity: identity("*")?,
            state_witness: text_witness(project_id.as_str()),
        },
        AutomationProfile::Collaborative => AutomationScope::Path {
            pattern: identity("**")?,
        },
        AutomationProfile::Controlled => AutomationScope::Path {
            pattern: identity("src/**")?,
        },
        AutomationProfile::Segregated => AutomationScope::Ownership {
            owner_id: identity("owner:architecture-governance")?,
        },
    })
}

const fn profile_precedence(profile: AutomationProfile) -> i32 {
    match profile {
        AutomationProfile::Solo => 100,
        AutomationProfile::Collaborative => 200,
        AutomationProfile::Controlled => 300,
        AutomationProfile::Segregated => 400,
    }
}

fn build_profile_definition(
    profile: AutomationProfile,
    project_id: &V6Identity,
    policy: AutomationPolicyWitness,
) -> Result<AutomationProfileDefinition, MachineError> {
    let project_digest = project_digest(project_id.as_str());
    let mut definition = AutomationProfileDefinition {
        schema_version: AUTOMATION_PROFILE_DEFINITION_VERSION.into(),
        profile,
        profile_id: identity(format!("profile:{}:{project_digest}", profile.as_str()))?,
        revision_id: identity(format!(
            "profile-revision:{}:1:{project_digest}",
            profile.as_str()
        ))?,
        revision: 1,
        policy,
        content_witness: zero_witness(),
    };
    definition.content_witness = compute_profile_witness(&definition)?;
    Ok(definition)
}

fn compute_profile_witness(
    definition: &AutomationProfileDefinition,
) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(definition).map_err(|error| {
        policy_error(
            ErrorKind::Internal,
            "profile_witness_failed",
            format!("encode profile definition: {error}"),
        )
    })?;
    value
        .as_object_mut()
        .expect("profile definition encodes as an object")
        .remove("content_witness");
    let bytes = serde_json::to_vec(&value).map_err(|error| {
        policy_error(
            ErrorKind::Internal,
            "profile_witness_failed",
            format!("encode profile witness input: {error}"),
        )
    })?;
    Ok(domain_witness(
        b"elements.automation-profile-definition/1\0",
        &bytes,
    ))
}

fn compute_catalog_witness(
    profiles: &BTreeMap<AutomationProfile, AutomationProfileDefinition>,
    policies: &BTreeMap<String, Vec<PolicyCatalogEntry>>,
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct CatalogWitnessInput<'a> {
        schema_version: &'static str,
        profiles: Vec<&'a AutomationProfileDefinition>,
        policies: Vec<(&'a str, PolicyOrigin, String)>,
    }
    let mut policy_bytes = Vec::new();
    for (policy_id, history) in policies {
        for entry in history {
            policy_bytes.push((
                policy_id.as_str(),
                entry.origin,
                encode_automation_governance_record(&AutomationGovernanceRecord::Policy(
                    entry.policy.clone(),
                ))
                .map_err(|error| {
                    policy_error(
                        ErrorKind::Internal,
                        "catalog_witness_failed",
                        format!("encode policy for catalog witness: {error}"),
                    )
                })?,
            ));
        }
    }
    let input = CatalogWitnessInput {
        schema_version: AUTOMATION_POLICY_CATALOG_VERSION,
        profiles: profiles.values().collect(),
        policies: policy_bytes,
    };
    let bytes = serde_json::to_vec(&input).map_err(|error| {
        policy_error(
            ErrorKind::Internal,
            "catalog_witness_failed",
            format!("encode catalog witness: {error}"),
        )
    })?;
    Ok(domain_witness(
        b"elements.automation-policy-catalog/1\0",
        &bytes,
    ))
}

fn policy_witness(policy: &AutomationPolicyRevision) -> AutomationPolicyWitness {
    AutomationPolicyWitness {
        policy_id: policy.policy_id.clone(),
        revision_id: policy.revision.revision_id.clone(),
        content_witness: policy.revision.content_witness.clone(),
    }
}

fn mandatory_exception_codes() -> Result<Vec<V6Identity>, MachineError> {
    MANDATORY_EXCEPTION_CODES
        .iter()
        .map(|code| identity(*code))
        .collect()
}

fn builtin_actor() -> Result<AutomationActor, MachineError> {
    Ok(AutomationActor {
        actor_id: identity(BUILTIN_CATALOG_ACTOR)?,
        kind: AutomationActorKind::Service,
        display_name: Some("Elements built-in policy catalog".into()),
    })
}

fn builtin_producer() -> Result<AutomationProducer, MachineError> {
    Ok(AutomationProducer {
        tool_id: identity(BUILTIN_CATALOG_TOOL)?,
        tool_version: identity(BUILTIN_CATALOG_TOOL_VERSION)?,
        model_id: None,
        session_id: None,
    })
}

fn identity(value: impl Into<String>) -> Result<V6Identity, MachineError> {
    V6Identity::new(value).map_err(|error| {
        policy_error(
            ErrorKind::Internal,
            "invalid_compiled_identity",
            error.to_string(),
        )
    })
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("zero witness always has valid shape")
}

fn text_witness(value: &str) -> ContentWitness {
    domain_witness(b"elements.automation-policy.text/1\0", value.as_bytes())
}

fn domain_witness(domain: &[u8], bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 formatter always has valid witness shape")
}

fn project_digest(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

fn enum_name(value: impl Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

fn policy_error(kind: ErrorKind, code: &'static str, message: impl Into<String>) -> MachineError {
    MachineError::new(kind, message, kind == ErrorKind::StaleState).with_detail("policy_code", code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use crate::{
        delegation_validation::DelegatedRole,
        profile_selection::{ProfileSelectionTarget, resolve_effective_profile},
        risk_classification::{
            ActionRiskFacts, ArchitectureEffect, FactStatus, ImpactFacts, MutationKind,
            PublicSurface, ReversalSupport, RiskPreflightRequest, RiskSupportingFact, ScopeEffect,
            preflight_action,
        },
    };
    use elements_schema::{AutomationEvidence, AutomationEvidenceFreshness, AutomationOperation};

    fn id(value: impl Into<String>) -> V6Identity {
        V6Identity::new(value).expect("test identity must be valid")
    }

    fn actor(actor_id: &str) -> AutomationActor {
        AutomationActor {
            actor_id: id(actor_id),
            kind: AutomationActorKind::Human,
            display_name: None,
        }
    }

    fn producer() -> AutomationProducer {
        AutomationProducer {
            tool_id: id("tool:policy-catalog-test"),
            tool_version: id("1.0.0"),
            model_id: None,
            session_id: Some(id("session:policy-catalog-test")),
        }
    }

    fn project_id() -> V6Identity {
        id("project:elements-rust")
    }

    fn project_scope() -> AutomationScope {
        AutomationScope::Project {
            project_id: project_id(),
        }
    }

    fn custom_rule(rule_id: &str, scope: AutomationScope) -> AutomationPolicyRule {
        AutomationPolicyRule {
            rule_id: id(rule_id),
            action_classes: vec![AutomationActionClass::ArchitectureMutation],
            scopes: vec![scope],
            handling: AutomationHandling::Checkpoint,
            exception_rule: false,
            self_approval: false,
            review_mode: AutomationReviewMode::AnyReviewer,
            review_timing: AutomationReviewTiming::BeforeApply,
            role_separation: AutomationRoleSeparation::None,
            self_application: false,
            quorum: 0,
            maximum_risk: AutomationRiskSeverity::Medium,
            impact_metric: AutomationImpactMetric::AffectedElements,
            maximum_impact: 100,
            evidence_max_age_seconds: 3_600,
            required_evidence: vec![
                AutomationEvidenceKind::Architecture,
                AutomationEvidenceKind::Delegation,
            ],
            mandatory_exception_codes: vec![id("risk:custom-review")],
            reversal_required: true,
            relationship_vocabulary_authority:
                AutomationRelationshipVocabularyAuthority::NotApplicable,
            maximum_delegation_lifetime_seconds: 7_200,
        }
    }

    fn custom_policy(
        suffix: &str,
        precedence: i32,
        effective_from: Option<&str>,
        expires_at: Option<&str>,
    ) -> AutomationPolicyRevision {
        let policy_id = id(format!("policy:repository:{suffix}"));
        let mut policy = AutomationPolicyRevision {
            schema_version: AUTOMATION_POLICY_SCHEMA_VERSION.into(),
            record_type: POLICY_RECORD_TYPE.into(),
            revision: elements_schema::AutomationRevision {
                stable_id: policy_id.clone(),
                revision_id: id(format!("policy-revision:repository:{suffix}:1")),
                revision: 1,
                previous_revision_id: None,
                previous_content_witness: None,
                recorded_at: id("2026-07-28T20:00:00Z"),
                recorded_by: actor("human:policy-author"),
                producer: producer(),
                content_witness: zero_witness(),
            },
            policy_id,
            name: format!("Repository {suffix} policy"),
            lifecycle: AutomationDefinitionLifecycle::Active,
            applicability: vec![project_scope()],
            precedence,
            rules: vec![custom_rule(
                &format!("policy-rule:repository:{suffix}:mutation"),
                project_scope(),
            )],
            effective_from: effective_from.map(id),
            expires_at: expires_at.map(id),
            supersedes: None,
            rationale: format!("Repository-owned {suffix} controls"),
        };
        let record = AutomationGovernanceRecord::Policy(policy.clone());
        policy.revision.content_witness =
            compute_automation_content_witness(&record).expect("custom policy must serialize");
        let validation = AutomationGovernanceRecord::Policy(policy.clone()).validate();
        assert!(!validation.has_errors(), "{validation:#?}");
        policy
    }

    fn lifecycle_change(
        policy: &AutomationPolicyRevision,
        revision_id: &str,
        target: AutomationDefinitionLifecycle,
        actor_id: &str,
        recorded_at: &str,
        rationale: &str,
    ) -> PolicyLifecycleChange {
        PolicyLifecycleChange {
            policy_id: policy.policy_id.clone(),
            revision_id: id(revision_id),
            expected_current: policy_witness(policy),
            target,
            recorded_at: id(recorded_at),
            actor: actor(actor_id),
            producer: producer(),
            rationale: rationale.into(),
        }
    }

    fn query(policies: &[&AutomationPolicyRevision]) -> PolicyResolutionQuery {
        PolicyResolutionQuery {
            project_id: project_id(),
            policy_ids: policies
                .iter()
                .map(|policy| policy.policy_id.clone())
                .collect(),
            expected_revisions: policies
                .iter()
                .map(|policy| policy_witness(policy))
                .collect(),
            action_class: AutomationActionClass::ArchitectureMutation,
            scope: project_scope(),
            risk: AutomationRiskSeverity::Routine,
            risk_codes: Vec::new(),
            impact: 1,
            evidence_age_seconds: 60,
            evidence_kinds: vec![
                AutomationEvidenceKind::Architecture,
                AutomationEvidenceKind::ChangeContract,
                AutomationEvidenceKind::Delegation,
            ],
            delegation_lifetime_seconds: 600,
            relationship_vocabulary_authority:
                AutomationRelationshipVocabularyAuthority::NotApplicable,
            reversal_available: true,
            evaluated_at: Some(id("2026-07-29T00:00:00Z")),
        }
    }

    fn routine_rule(policy: &AutomationPolicyRevision) -> &AutomationPolicyRule {
        policy
            .rules
            .iter()
            .find(|rule| rule.rule_id.as_str().ends_with(":routine"))
            .expect("built-in policy must expose a routine rule")
    }

    fn exception_rule(policy: &AutomationPolicyRevision) -> &AutomationPolicyRule {
        policy
            .rules
            .iter()
            .find(|rule| rule.rule_id.as_str().ends_with(":mandatory-exception"))
            .expect("built-in policy must expose an exception rule")
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn all_profiles_expand_completely_and_progress_controls_deterministically() {
        struct Expected {
            profile: AutomationProfile,
            precedence: i32,
            handling: AutomationHandling,
            review_mode: AutomationReviewMode,
            review_timing: AutomationReviewTiming,
            separation: AutomationRoleSeparation,
            self_approval: bool,
            self_application: bool,
            quorum: u16,
            risk: AutomationRiskSeverity,
            impact: u64,
            evidence_age: u64,
            delegation_lifetime: u64,
        }
        let expected = [
            Expected {
                profile: AutomationProfile::Solo,
                precedence: 100,
                handling: AutomationHandling::AutomaticAction,
                review_mode: AutomationReviewMode::SameActor,
                review_timing: AutomationReviewTiming::AfterApply,
                separation: AutomationRoleSeparation::None,
                self_approval: true,
                self_application: true,
                quorum: 0,
                risk: AutomationRiskSeverity::Low,
                impact: 256,
                evidence_age: 86_400,
                delegation_lifetime: 86_400,
            },
            Expected {
                profile: AutomationProfile::Collaborative,
                precedence: 200,
                handling: AutomationHandling::Checkpoint,
                review_mode: AutomationReviewMode::AnyReviewer,
                review_timing: AutomationReviewTiming::BeforeApply,
                separation: AutomationRoleSeparation::None,
                self_approval: false,
                self_application: true,
                quorum: 0,
                risk: AutomationRiskSeverity::Low,
                impact: 128,
                evidence_age: 3_600,
                delegation_lifetime: 28_800,
            },
            Expected {
                profile: AutomationProfile::Controlled,
                precedence: 300,
                handling: AutomationHandling::HumanDecision,
                review_mode: AutomationReviewMode::SeparateReviewerAndApplier,
                review_timing: AutomationReviewTiming::BeforeApply,
                separation: AutomationRoleSeparation::AllRolesDistinct,
                self_approval: false,
                self_application: false,
                quorum: 0,
                risk: AutomationRiskSeverity::Low,
                impact: 64,
                evidence_age: 900,
                delegation_lifetime: 14_400,
            },
            Expected {
                profile: AutomationProfile::Segregated,
                precedence: 400,
                handling: AutomationHandling::HumanDecision,
                review_mode: AutomationReviewMode::Quorum,
                review_timing: AutomationReviewTiming::BeforeApply,
                separation: AutomationRoleSeparation::AllRolesDistinct,
                self_approval: false,
                self_application: false,
                quorum: 2,
                risk: AutomationRiskSeverity::Low,
                impact: 16,
                evidence_age: 300,
                delegation_lifetime: 3_600,
            },
        ];

        let first = AutomationPolicyCatalog::shipped(&project_id()).unwrap();
        let second = AutomationPolicyCatalog::shipped(&project_id()).unwrap();
        assert_eq!(first.catalog_witness(), second.catalog_witness());
        assert_eq!(first.list_profiles(), second.list_profiles());
        assert_eq!(
            first
                .list_profiles()
                .iter()
                .map(|definition| definition.profile)
                .collect::<Vec<_>>(),
            AutomationProfile::ALL
        );

        for expected in expected {
            let one = first.expand_profile(expected.profile).unwrap();
            let two = second.expand_profile(expected.profile).unwrap();
            assert_eq!(one, two);
            assert_eq!(one.catalog_witness, *first.catalog_witness());
            assert_eq!(one.policy.precedence, expected.precedence);
            assert_eq!(one.policy.lifecycle, AutomationDefinitionLifecycle::Active);
            assert!(one.policy.effective_from.is_some());
            assert!(one.policy.expires_at.is_none());
            assert_eq!(
                compute_automation_content_witness(&AutomationGovernanceRecord::Policy(
                    one.policy.clone()
                ))
                .unwrap(),
                one.policy.revision.content_witness
            );
            assert_eq!(
                compute_profile_witness(&one.definition).unwrap(),
                one.definition.content_witness
            );

            let routine = routine_rule(&one.policy);
            assert_eq!(routine.handling, expected.handling);
            assert_eq!(routine.review_mode, expected.review_mode);
            assert_eq!(routine.review_timing, expected.review_timing);
            assert_eq!(routine.role_separation, expected.separation);
            assert_eq!(routine.self_approval, expected.self_approval);
            assert_eq!(routine.self_application, expected.self_application);
            assert_eq!(routine.quorum, expected.quorum);
            assert_eq!(routine.maximum_risk, expected.risk);
            assert_eq!(
                routine.impact_metric,
                AutomationImpactMetric::AffectedElements
            );
            assert_eq!(routine.maximum_impact, expected.impact);
            assert_eq!(routine.evidence_max_age_seconds, expected.evidence_age);
            assert_eq!(
                routine.maximum_delegation_lifetime_seconds,
                expected.delegation_lifetime
            );
            assert_eq!(
                routine.required_evidence,
                [
                    AutomationEvidenceKind::Architecture,
                    AutomationEvidenceKind::ChangeContract,
                    AutomationEvidenceKind::Delegation,
                ]
            );
            assert_eq!(
                routine
                    .mandatory_exception_codes
                    .iter()
                    .map(V6Identity::as_str)
                    .collect::<Vec<_>>(),
                MANDATORY_EXCEPTION_CODES
            );
            assert!(routine.reversal_required);
            assert_eq!(
                routine.relationship_vocabulary_authority,
                AutomationRelationshipVocabularyAuthority::NotApplicable
            );

            let exception = exception_rule(&one.policy);
            assert_eq!(exception.handling, AutomationHandling::HumanDecision);
            assert_eq!(exception.review_timing, AutomationReviewTiming::BeforeApply);
            assert!(!exception.self_approval);
            assert!(!exception.self_application);
            assert_eq!(
                exception.relationship_vocabulary_authority,
                AutomationRelationshipVocabularyAuthority::ScopedExtensionNamespaces
            );
            assert!(
                exception
                    .action_classes
                    .contains(&AutomationActionClass::RelationshipVocabulary)
            );
            assert!(
                exception
                    .required_evidence
                    .contains(&AutomationEvidenceKind::Review)
            );
            assert_eq!(
                exception.maximum_delegation_lifetime_seconds,
                expected.delegation_lifetime
            );
        }
    }

    #[test]
    fn custom_policy_addition_preserves_every_builtin_definition_and_revision() {
        let mut catalog = AutomationPolicyCatalog::shipped(&project_id()).unwrap();
        let before = AutomationProfile::ALL
            .into_iter()
            .map(|profile| catalog.expand_profile(profile).unwrap())
            .collect::<Vec<_>>();
        let before_witness = catalog.catalog_witness().clone();
        let custom = custom_policy("addition", 1_000, Some("2026-07-01T00:00:00Z"), None);
        let expected = policy_witness(&custom);

        assert_eq!(catalog.add_custom(custom.clone()).unwrap(), expected);
        assert_ne!(catalog.catalog_witness(), &before_witness);
        assert_eq!(catalog.policies.len(), 5);
        let current = catalog.current(custom.policy_id.as_str()).unwrap();
        assert_eq!(current.origin, PolicyOrigin::Repository);
        assert_eq!(current.policy, custom);
        for (index, profile) in AutomationProfile::ALL.into_iter().enumerate() {
            let expanded = catalog.expand_profile(profile).unwrap();
            assert_eq!(expanded.definition, before[index].definition);
            assert_eq!(expanded.policy, before[index].policy);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lifecycle_changes_append_attributed_exact_history_and_reject_stale_cas() {
        let mut catalog = AutomationPolicyCatalog::shipped(&project_id()).unwrap();
        let custom = custom_policy("lifecycle", 1_000, Some("2026-07-01T00:00:00Z"), None);
        let first_witness = catalog.add_custom(custom.clone()).unwrap();

        let deprecated_request = lifecycle_change(
            &custom,
            "policy-revision:repository:lifecycle:2",
            AutomationDefinitionLifecycle::Deprecated,
            "human:deprecator",
            "2026-07-29T01:00:00Z",
            "Deprecated after review",
        );
        let deprecated_witness = catalog.transition(deprecated_request.clone()).unwrap();
        let history = catalog
            .history_page(custom.policy_id.as_str(), PolicyPageRequest::default())
            .unwrap()
            .items;
        assert_eq!(history.len(), 2);
        let deprecated = &history[1].policy;
        assert_eq!(
            deprecated.lifecycle,
            AutomationDefinitionLifecycle::Deprecated
        );
        assert_eq!(deprecated.revision.revision, 2);
        assert_eq!(
            deprecated.revision.previous_revision_id.as_ref(),
            Some(&first_witness.revision_id)
        );
        assert_eq!(
            deprecated.revision.previous_content_witness.as_ref(),
            Some(&first_witness.content_witness)
        );
        assert_eq!(
            deprecated.revision.recorded_by.actor_id.as_str(),
            "human:deprecator"
        );
        assert_eq!(deprecated.rationale, "Deprecated after review");

        let stale = catalog.transition(deprecated_request).unwrap_err();
        assert_eq!(stale.kind, ErrorKind::StaleState);
        assert_eq!(
            stale.details.get("policy_code").map(String::as_str),
            Some("stale_policy_revision")
        );

        let superseded_request = lifecycle_change(
            deprecated,
            "policy-revision:repository:lifecycle:3",
            AutomationDefinitionLifecycle::Superseded,
            "human:superseder",
            "2026-07-29T02:00:00Z",
            "Superseded by a narrower policy",
        );
        let superseded_witness = catalog.transition(superseded_request).unwrap();
        let history = catalog
            .history_page(custom.policy_id.as_str(), PolicyPageRequest::default())
            .unwrap()
            .items;
        assert_eq!(history.len(), 3);
        let superseded = &history[2].policy;
        assert_eq!(
            superseded.lifecycle,
            AutomationDefinitionLifecycle::Superseded
        );
        assert_eq!(
            superseded.revision.previous_content_witness.as_ref(),
            Some(&deprecated_witness.content_witness)
        );
        assert_eq!(superseded.supersedes.as_ref(), Some(&deprecated_witness));
        assert_eq!(
            superseded.revision.recorded_by.actor_id.as_str(),
            "human:superseder"
        );
        assert_eq!(policy_witness(superseded), superseded_witness);

        let withdrawn_custom =
            custom_policy("withdrawal", 1_001, Some("2026-07-01T00:00:00Z"), None);
        catalog.add_custom(withdrawn_custom.clone()).unwrap();
        catalog
            .transition(lifecycle_change(
                &withdrawn_custom,
                "policy-revision:repository:withdrawal:2",
                AutomationDefinitionLifecycle::Withdrawn,
                "human:withdrawer",
                "2026-07-29T03:00:00Z",
                "Withdrawn after review",
            ))
            .unwrap();
        let withdrawn_history = catalog
            .history_page(
                withdrawn_custom.policy_id.as_str(),
                PolicyPageRequest::default(),
            )
            .unwrap()
            .items;
        assert_eq!(withdrawn_history.len(), 2);
        assert_eq!(
            withdrawn_history[1].policy.lifecycle,
            AutomationDefinitionLifecycle::Withdrawn
        );
        assert_eq!(
            withdrawn_history[1]
                .policy
                .revision
                .recorded_by
                .actor_id
                .as_str(),
            "human:withdrawer"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn resolution_reports_every_fail_closed_outcome_and_equal_precedence_conflict() {
        let active = custom_policy(
            "active",
            1_000,
            Some("2026-07-01T00:00:00Z"),
            Some("2026-08-01T00:00:00Z"),
        );
        let conflict = custom_policy(
            "conflict",
            1_000,
            Some("2026-07-01T00:00:00Z"),
            Some("2026-08-01T00:00:00Z"),
        );
        let withdrawn = custom_policy(
            "withdrawn-resolution",
            900,
            Some("2026-07-01T00:00:00Z"),
            None,
        );
        let mut catalog = AutomationPolicyCatalog::with_repository_policies(
            &project_id(),
            vec![active.clone(), conflict.clone(), withdrawn.clone()],
        )
        .unwrap();
        catalog
            .transition(lifecycle_change(
                &withdrawn,
                "policy-revision:repository:withdrawn-resolution:2",
                AutomationDefinitionLifecycle::Withdrawn,
                "human:withdrawer",
                "2026-07-28T23:00:00Z",
                "Withdraw before evaluation",
            ))
            .unwrap();
        let withdrawn_current = catalog
            .current(withdrawn.policy_id.as_str())
            .unwrap()
            .policy
            .clone();

        let resolved = catalog.resolve(&query(&[&active]));
        assert_eq!(resolved.outcome, PolicyResolutionOutcome::Resolved);
        assert_eq!(resolved.rationale_code, "resolved_unique_precedence");
        assert_eq!(
            resolved.winner.as_ref().map(|winner| &winner.policy),
            Some(&policy_witness(&active))
        );

        let mut missing_query = query(&[&active]);
        missing_query.policy_ids = vec![id("policy:repository:missing")];
        missing_query.expected_revisions[0].policy_id = id("policy:repository:missing");
        let missing = catalog.resolve(&missing_query);
        assert_eq!(missing.outcome, PolicyResolutionOutcome::Missing);
        assert_eq!(missing.rationale_code, "missing_policy");

        let mut stale_query = query(&[&active]);
        stale_query.expected_revisions = vec![AutomationPolicyWitness {
            policy_id: active.policy_id.clone(),
            revision_id: id("policy-revision:repository:active:stale"),
            content_witness: active.revision.content_witness.clone(),
        }];
        let stale = catalog.resolve(&stale_query);
        assert_eq!(stale.outcome, PolicyResolutionOutcome::Stale);
        assert_eq!(stale.rationale_code, "stale_policy_witness");

        let withdrawn_result = catalog.resolve(&query(&[&withdrawn_current]));
        assert_eq!(withdrawn_result.outcome, PolicyResolutionOutcome::Withdrawn);
        assert_eq!(withdrawn_result.rationale_code, "policy_withdrawn");

        let mut expired_query = query(&[&active]);
        expired_query.evaluated_at = Some(id("2026-08-01T00:00:00Z"));
        let expired = catalog.resolve(&expired_query);
        assert_eq!(expired.outcome, PolicyResolutionOutcome::Expired);
        assert_eq!(expired.rationale_code, "policy_outside_validity");

        let mut inapplicable_query = query(&[&active]);
        inapplicable_query.scope = AutomationScope::Path {
            pattern: id("outside/**"),
        };
        let inapplicable = catalog.resolve(&inapplicable_query);
        assert_eq!(inapplicable.outcome, PolicyResolutionOutcome::Inapplicable);
        assert_eq!(inapplicable.rationale_code, "no_applicable_policy_rule");

        let conflict_result = catalog.resolve(&query(&[&active, &conflict]));
        assert_eq!(conflict_result.outcome, PolicyResolutionOutcome::Conflict);
        assert_eq!(
            conflict_result.rationale_code,
            "equal_precedence_policy_or_rule_conflict"
        );
        assert_eq!(conflict_result.candidates.len(), 2);
        let candidate_ids = conflict_result
            .candidates
            .iter()
            .map(|candidate| candidate.policy.policy_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            candidate_ids,
            ["policy:repository:active", "policy:repository:conflict"]
        );
    }

    #[test]
    fn public_catalog_views_are_bounded_stable_and_preserve_audit_history() {
        let mut catalog = AutomationPolicyCatalog::shipped(&project_id()).unwrap();
        let custom = custom_policy("views", 1_000, Some("2026-07-01T00:00:00Z"), None);
        catalog.add_custom(custom.clone()).unwrap();
        catalog
            .transition(lifecycle_change(
                &custom,
                "policy-revision:repository:views:2",
                AutomationDefinitionLifecycle::Deprecated,
                "human:catalog-reviewer",
                "2026-07-29T01:00:00Z",
                "Retained for audit after deprecation",
            ))
            .unwrap();

        let first_page = catalog
            .list(PolicyPageRequest {
                offset: 0,
                limit: 2,
            })
            .unwrap();
        assert_eq!(first_page.total, 5);
        assert_eq!(first_page.items.len(), 2);
        assert!(first_page.has_more);
        assert!(
            first_page
                .items
                .windows(2)
                .all(|pair| pair[0].policy.policy_id < pair[1].policy.policy_id)
        );

        let shown = catalog.show(custom.policy_id.as_str()).unwrap();
        assert_eq!(
            shown.policy.lifecycle,
            AutomationDefinitionLifecycle::Deprecated
        );
        let history = catalog
            .history_page(
                custom.policy_id.as_str(),
                PolicyPageRequest {
                    offset: 0,
                    limit: 1,
                },
            )
            .unwrap();
        assert_eq!(history.total, 2);
        assert_eq!(history.items[0].policy.revision.revision, 1);
        assert!(history.has_more);

        for page in [
            PolicyPageRequest {
                offset: 0,
                limit: 0,
            },
            PolicyPageRequest {
                offset: 0,
                limit: MAX_POLICY_PAGE_LIMIT + 1,
            },
        ] {
            let error = catalog.list(page).unwrap_err();
            assert_eq!(
                error.details.get("policy_code").map(String::as_str),
                Some("invalid_page_limit")
            );
        }
    }

    #[test]
    fn builtins_route_routine_work_and_mandatory_exceptions_by_exact_scope() {
        let catalog = AutomationPolicyCatalog::shipped(&project_id()).unwrap();
        let cases = [
            (
                AutomationProfile::Solo,
                AutomationScope::Path {
                    pattern: id("README.md"),
                },
                AutomationHandling::AutomaticAction,
            ),
            (
                AutomationProfile::Collaborative,
                AutomationScope::Path {
                    pattern: id("docs/guide.md"),
                },
                AutomationHandling::Checkpoint,
            ),
            (
                AutomationProfile::Controlled,
                AutomationScope::Path {
                    pattern: id("src/lib.rs"),
                },
                AutomationHandling::HumanDecision,
            ),
            (
                AutomationProfile::Segregated,
                AutomationScope::Ownership {
                    owner_id: id("owner:architecture-governance"),
                },
                AutomationHandling::HumanDecision,
            ),
        ];

        for (profile, scope, routine_handling) in cases {
            let policy = catalog.expand_profile(profile).unwrap().policy;
            let mut routine = query(&[&policy]);
            routine.scope = scope;
            let result = catalog.resolve(&routine);
            assert_eq!(result.outcome, PolicyResolutionOutcome::Resolved);
            let winner = result.winner.unwrap();
            assert_eq!(winner.handling, routine_handling);
            assert!(!winner.rule.exception_rule);

            let mut exception = routine;
            exception.risk_codes = vec![id("risk:destructive")];
            let result = catalog.resolve(&exception);
            assert_eq!(result.outcome, PolicyResolutionOutcome::Resolved);
            let winner = result.winner.unwrap();
            assert_eq!(winner.handling, AutomationHandling::HumanDecision);
            assert!(winner.rule.exception_rule);
            assert!(
                winner
                    .rule
                    .mandatory_exception_codes
                    .contains(&id("risk:destructive"))
            );
        }
    }

    #[test]
    fn resolution_fails_closed_for_project_time_witness_and_scope_gaps() {
        let active = custom_policy("fail-closed", 1_000, Some("2026-07-01T00:00:00Z"), None);
        let catalog =
            AutomationPolicyCatalog::with_repository_policies(&project_id(), vec![active.clone()])
                .unwrap();

        let mut incomplete = query(&[&active]);
        incomplete.expected_revisions.clear();
        assert_eq!(
            catalog.resolve(&incomplete).rationale_code,
            "incomplete_policy_witness_set"
        );

        let mut wrong_project = query(&[&active]);
        wrong_project.project_id = id("project:other");
        assert_eq!(
            catalog.resolve(&wrong_project).rationale_code,
            "policy_catalog_project_mismatch"
        );

        let mut invalid_time = query(&[&active]);
        invalid_time.evaluated_at = Some(id("2026-07-29"));
        assert_eq!(
            catalog.resolve(&invalid_time).rationale_code,
            "invalid_policy_evaluation_time"
        );

        let mut outside_scope = query(&[&active]);
        outside_scope.scope = AutomationScope::Path {
            pattern: id("src/lib.rs"),
        };
        assert_eq!(
            catalog.resolve(&outside_scope).outcome,
            PolicyResolutionOutcome::Inapplicable
        );

        let solo = catalog
            .expand_profile(AutomationProfile::Solo)
            .unwrap()
            .policy;
        let mut traversal = query(&[&solo]);
        traversal.scope = AutomationScope::Path {
            pattern: id("src/../Cargo.toml"),
        };
        assert_eq!(
            catalog.resolve(&traversal).outcome,
            PolicyResolutionOutcome::Inapplicable
        );

        let mut excessive_authority = query(&[&solo]);
        excessive_authority.action_class = AutomationActionClass::RelationshipVocabulary;
        excessive_authority.relationship_vocabulary_authority =
            AutomationRelationshipVocabularyAuthority::ElementsCoreRegistry;
        assert_eq!(
            catalog.resolve(&excessive_authority).outcome,
            PolicyResolutionOutcome::Inapplicable
        );
    }

    #[test]
    fn lifecycle_changes_require_canonical_monotonic_audit_times() {
        let policy = custom_policy("audit-time", 1_000, Some("2026-07-01T00:00:00Z"), None);
        let mut catalog =
            AutomationPolicyCatalog::with_repository_policies(&project_id(), vec![policy.clone()])
                .unwrap();

        let mut malformed = lifecycle_change(
            &policy,
            "policy-revision:repository:audit-time:malformed",
            AutomationDefinitionLifecycle::Deprecated,
            "human:reviewer",
            "not-a-time",
            "Malformed time",
        );
        let error = catalog.transition(malformed.clone()).unwrap_err();
        assert_eq!(
            error.details.get("policy_code").map(String::as_str),
            Some("invalid_policy_recorded_at")
        );

        malformed.recorded_at = policy.revision.recorded_at.clone();
        let error = catalog.transition(malformed).unwrap_err();
        assert_eq!(
            error.details.get("policy_code").map(String::as_str),
            Some("non_monotonic_policy_recorded_at")
        );
    }

    #[test]
    fn lifecycle_outcomes_are_distinct_and_imported_transitions_are_validated() {
        let mut proposed = custom_policy("proposed", 1_000, Some("2026-07-01T00:00:00Z"), None);
        proposed.lifecycle = AutomationDefinitionLifecycle::Proposed;
        proposed.revision.content_witness = zero_witness();
        proposed.revision.content_witness = compute_automation_content_witness(
            &AutomationGovernanceRecord::Policy(proposed.clone()),
        )
        .unwrap();
        let proposed_catalog = AutomationPolicyCatalog::with_repository_policies(
            &project_id(),
            vec![proposed.clone()],
        )
        .unwrap();
        assert_eq!(
            proposed_catalog.resolve(&query(&[&proposed])).outcome,
            PolicyResolutionOutcome::Proposed
        );

        let active = custom_policy("status", 1_000, Some("2026-07-01T00:00:00Z"), None);
        let mut catalog =
            AutomationPolicyCatalog::with_repository_policies(&project_id(), vec![active.clone()])
                .unwrap();
        catalog
            .transition(lifecycle_change(
                &active,
                "policy-revision:repository:status:2",
                AutomationDefinitionLifecycle::Deprecated,
                "human:deprecator",
                "2026-07-29T01:00:00Z",
                "Deprecate",
            ))
            .unwrap();
        let deprecated = catalog
            .current(active.policy_id.as_str())
            .unwrap()
            .policy
            .clone();
        assert_eq!(
            catalog.resolve(&query(&[&deprecated])).outcome,
            PolicyResolutionOutcome::Deprecated
        );
        catalog
            .transition(lifecycle_change(
                &deprecated,
                "policy-revision:repository:status:3",
                AutomationDefinitionLifecycle::Superseded,
                "human:superseder",
                "2026-07-29T02:00:00Z",
                "Supersede",
            ))
            .unwrap();
        let superseded = catalog
            .current(active.policy_id.as_str())
            .unwrap()
            .policy
            .clone();
        assert_eq!(
            catalog.resolve(&query(&[&superseded])).outcome,
            PolicyResolutionOutcome::Superseded
        );

        let mut illegal = active.clone();
        illegal.revision.revision = 2;
        illegal.revision.revision_id = id("policy-revision:repository:status:illegal");
        illegal.revision.previous_revision_id = Some(active.revision.revision_id.clone());
        illegal.revision.previous_content_witness = Some(active.revision.content_witness.clone());
        illegal.revision.recorded_at = id("2026-07-29T03:00:00Z");
        illegal.revision.content_witness = zero_witness();
        illegal.revision.content_witness = compute_automation_content_witness(
            &AutomationGovernanceRecord::Policy(illegal.clone()),
        )
        .unwrap();
        let error =
            AutomationPolicyCatalog::with_repository_policies(&project_id(), vec![active, illegal])
                .unwrap_err();
        assert_eq!(
            error.details.get("policy_code").map(String::as_str),
            Some("invalid_policy_transition")
        );
    }

    #[test]
    fn repository_input_order_does_not_change_catalog_witness_or_views() {
        let alpha = custom_policy("alpha", 1_000, Some("2026-07-01T00:00:00Z"), None);
        let beta = custom_policy("beta", 1_001, Some("2026-07-01T00:00:00Z"), None);
        let forward = AutomationPolicyCatalog::with_repository_policies(
            &project_id(),
            vec![alpha.clone(), beta.clone()],
        )
        .unwrap();
        let reverse =
            AutomationPolicyCatalog::with_repository_policies(&project_id(), vec![beta, alpha])
                .unwrap();

        assert_eq!(forward.catalog_witness(), reverse.catalog_witness());
        assert_eq!(forward.list_profiles(), reverse.list_profiles());
        assert_eq!(forward.policies, reverse.policies);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn missing_custom_routine_evidence_routes_same_policy_exception_only() {
        let mut custom = custom_policy(
            "required-policy-evidence",
            1_000,
            Some("2026-07-01T00:00:00Z"),
            None,
        );
        custom.rules[0].required_evidence = vec![AutomationEvidenceKind::Policy];
        let mut exception = custom.rules[0].clone();
        exception.rule_id = id("policy-rule:repository:required-policy-evidence:exception");
        exception.exception_rule = true;
        exception.handling = AutomationHandling::HumanDecision;
        exception.required_evidence = vec![AutomationEvidenceKind::Review];
        custom.rules.push(exception);
        custom.revision.content_witness = zero_witness();
        custom.revision.content_witness =
            compute_automation_content_witness(&AutomationGovernanceRecord::Policy(custom.clone()))
                .unwrap();
        let catalog =
            AutomationPolicyCatalog::with_repository_policies(&project_id(), vec![custom.clone()])
                .unwrap();
        let mut custom_query = query(&[&custom]);
        custom_query.evidence_kinds = vec![
            AutomationEvidenceKind::Architecture,
            AutomationEvidenceKind::ChangeContract,
            AutomationEvidenceKind::Delegation,
            AutomationEvidenceKind::Review,
        ];
        let resolved = catalog.resolve(&custom_query);
        let winner = resolved.winner.expect("exception must be selected");
        assert!(winner.rule.exception_rule);
        assert_eq!(winner.policy.policy_id, custom.policy_id);
        assert_eq!(
            winner.routed_missing_evidence,
            vec![AutomationEvidenceKind::Policy]
        );

        let solo = catalog.expand_profile(AutomationProfile::Solo).unwrap();
        let mut built_query = query(&[&solo.policy]);
        built_query.scope = AutomationScope::Project {
            project_id: project_id(),
        };
        let built = catalog.resolve(&built_query);
        assert!(
            !built
                .winner
                .expect("baseline evidence permits built-in routine")
                .rule
                .exception_rule
        );

        let mut policy_revisions = vec![solo.definition.policy];
        policy_revisions.push(policy_witness(&custom));
        let target = ProfileSelectionTarget {
            profile_id: solo.definition.profile_id,
            policy_revisions,
        };
        let evaluated_at = id("2026-07-29T00:00:00Z");
        let selection = resolve_effective_profile(
            Path::new("unused-selection-store"),
            &catalog,
            &project_id(),
            Some(&target),
            &evaluated_at,
        )
        .unwrap();
        let evidence = custom_query
            .evidence_kinds
            .iter()
            .enumerate()
            .map(|(index, kind)| AutomationEvidence {
                evidence_id: id(format!("evidence:custom:{index}")),
                kind: *kind,
                source: id("source:custom-policy-test"),
                content_witness: zero_witness(),
                observed_at: evaluated_at.clone(),
                freshness: AutomationEvidenceFreshness::Current,
            })
            .collect::<Vec<_>>();
        let operation = AutomationOperation {
            action_id: id("action:custom-missing-policy"),
            action_class: AutomationActionClass::ArchitectureMutation,
            scopes: vec![project_scope()],
            payload_witness: zero_witness(),
            before_witness: Some(zero_witness()),
            after_witness: Some(zero_witness()),
        };
        let facts = ActionRiskFacts {
            mutation: MutationKind::Modify,
            record_status: FactStatus::Current,
            relationship_vocabulary: crate::risk_classification::RelationshipVocabularyEffect::None,
            relationship_type_id: None,
            relationship_vocabulary_authority:
                AutomationRelationshipVocabularyAuthority::NotApplicable,
            architecture: ArchitectureEffect::None,
            architecture_status: FactStatus::Current,
            scope_effect: ScopeEffect::SameScope,
            public_surface: PublicSurface::Internal,
            sensitive_boundaries: Vec::new(),
            ambiguity_status: FactStatus::Current,
            impact: ImpactFacts {
                metric: AutomationImpactMetric::AffectedElements,
                affected_element_ids: vec![id("element:custom")],
                affected_count: 1,
                status: FactStatus::Current,
                content_witness: zero_witness(),
            },
            reversal: ReversalSupport::Available,
            explicit_exception_codes: Vec::new(),
        };
        let evidence_ids = evidence
            .iter()
            .map(|item| item.evidence_id.clone())
            .collect::<Vec<_>>();
        let preflight = preflight_action(
            &catalog,
            &RiskPreflightRequest {
                project_id: &project_id(),
                evaluated_at: &evaluated_at,
                effective_selection: &selection,
                selection_store_path: Path::new("unused-selection-store"),
                invocation_override: Some(&target),
                delegation_lifetime_seconds: 60,
                evidence: &evidence,
                operation: &operation,
                facts: &facts,
                evidence_ids: &evidence_ids,
                delegated_role: DelegatedRole::Proposer,
            },
        )
        .unwrap();
        assert_eq!(
            preflight
                .risk_codes
                .iter()
                .map(V6Identity::as_str)
                .collect::<Vec<_>>(),
            vec!["risk:incomplete-evidence"]
        );
        assert!(preflight.supporting_facts.iter().any(|fact| matches!(
            fact,
            RiskSupportingFact::Evidence {
                evidence_kind: AutomationEvidenceKind::Policy,
                status: FactStatus::Missing,
                ..
            }
        )));
        assert!(!preflight.supporting_facts.iter().any(|fact| matches!(
            fact,
            RiskSupportingFact::Evidence {
                evidence_kind: AutomationEvidenceKind::Review,
                status: FactStatus::Missing,
                ..
            }
        )));
    }
}
