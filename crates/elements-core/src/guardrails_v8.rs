//! Structured, post-correspondence guardrails for Specification 8.
//!
//! Guardrails are deliberately independent from correspondence findings.  A
//! match is evidence and never becomes permission merely because a policy was
//! selected.

use elements_schema::{GuardrailDecision, GuardrailPolicy, V6Identity, V8Guardrail};
use serde::{Deserialize, Serialize};

pub const V8_DEFAULT_POLICY_PROFILE: &str = "elements.policy.specification-8.default/1.0";
pub const V8_PROTECTED_REVIEW_POLICY_PROFILE: &str =
    "elements.policy.specification-8.protected-review/1.0";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V8Operation {
    Observe,
    Create,
    Update,
    Move,
    Delete,
}

impl V8Operation {
    #[must_use]
    pub const fn is_destructive(self) -> bool {
        matches!(self, Self::Update | Self::Move | Self::Delete)
    }
}

/// Structured facts supplied by the caller of a mutation or comparison.
/// Advisory prose is intentionally absent from this type.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8GuardrailContext {
    #[serde(default)]
    pub operation: Option<V8Operation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_identity: Option<V6Identity>,
    #[serde(default)]
    pub identity_collision: bool,
    #[serde(default)]
    pub protected_accepted_history: bool,
    #[serde(default)]
    pub required_boundary_violation: bool,
    #[serde(default)]
    pub structurally_impossible: bool,
    #[serde(default)]
    pub review_required: bool,
}

/// Structured condition interpreted by an advertised v8 policy profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V8GuardrailCondition {
    DestructiveTargetNotExact,
    IdentityCollision,
    ProtectedAcceptedHistory,
    RequiredBoundaryViolation,
    StructurallyImpossible,
    ReviewRequired,
}

/// Enforcement chosen by a profile when a structured condition holds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V8GuardrailEffect {
    Block,
    SelectedPolicyLevel,
}

/// One attributable row in a v8 guardrail policy table.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct V8GuardrailRule {
    pub condition: V8GuardrailCondition,
    pub effect: V8GuardrailEffect,
    pub reason: &'static str,
}

/// An advertised, selectable v8 guardrail policy profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct V8GuardrailPolicyProfile {
    policy_profile: &'static str,
    description: &'static str,
    rules: &'static [V8GuardrailRule],
}

impl V8GuardrailPolicyProfile {
    #[must_use]
    pub const fn policy_profile(self) -> &'static str {
        self.policy_profile
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        self.description
    }

    #[must_use]
    pub const fn rules(self) -> &'static [V8GuardrailRule] {
        self.rules
    }
}

const DEFAULT_POLICY_RULES: &[V8GuardrailRule] = &[
    V8GuardrailRule {
        condition: V8GuardrailCondition::DestructiveTargetNotExact,
        effect: V8GuardrailEffect::Block,
        reason: "destructive operation requires one exact correspondence target identity",
    },
    V8GuardrailRule {
        condition: V8GuardrailCondition::IdentityCollision,
        effect: V8GuardrailEffect::Block,
        reason: "identity collision requires disambiguation",
    },
    V8GuardrailRule {
        condition: V8GuardrailCondition::ProtectedAcceptedHistory,
        effect: V8GuardrailEffect::Block,
        reason: "protected accepted history cannot be changed by this operation",
    },
    V8GuardrailRule {
        condition: V8GuardrailCondition::RequiredBoundaryViolation,
        effect: V8GuardrailEffect::Block,
        reason: "configured required boundary would be crossed",
    },
    V8GuardrailRule {
        condition: V8GuardrailCondition::StructurallyImpossible,
        effect: V8GuardrailEffect::Block,
        reason: "requested structural change cannot be represented safely",
    },
    V8GuardrailRule {
        condition: V8GuardrailCondition::ReviewRequired,
        effect: V8GuardrailEffect::SelectedPolicyLevel,
        reason: "selected policy requires review",
    },
];

const PROTECTED_REVIEW_POLICY_RULES: &[V8GuardrailRule] = &[
    DEFAULT_POLICY_RULES[0],
    DEFAULT_POLICY_RULES[1],
    DEFAULT_POLICY_RULES[2],
    DEFAULT_POLICY_RULES[3],
    DEFAULT_POLICY_RULES[4],
    V8GuardrailRule {
        condition: V8GuardrailCondition::ReviewRequired,
        effect: V8GuardrailEffect::Block,
        reason: "protected review policy requires review before proceeding",
    },
];

const V8_POLICY_PROFILES: &[V8GuardrailPolicyProfile] = &[
    V8GuardrailPolicyProfile {
        policy_profile: V8_DEFAULT_POLICY_PROFILE,
        description: "hard safety blocks; configured review follows the selected policy level",
        rules: DEFAULT_POLICY_RULES,
    },
    V8GuardrailPolicyProfile {
        policy_profile: V8_PROTECTED_REVIEW_POLICY_PROFILE,
        description: "hard safety and configured review block",
        rules: PROTECTED_REVIEW_POLICY_RULES,
    },
];

/// Return every built-in v8 policy profile in stable identity order.
#[must_use]
pub const fn v8_guardrail_policy_profiles() -> &'static [V8GuardrailPolicyProfile] {
    V8_POLICY_PROFILES
}

/// Resolve an advertised v8 policy profile by its exact identity.
#[must_use]
pub fn v8_guardrail_policy_profile(
    policy_profile: &V6Identity,
) -> Option<&'static V8GuardrailPolicyProfile> {
    V8_POLICY_PROFILES
        .iter()
        .find(|profile| profile.policy_profile == policy_profile.as_str())
}

/// Return the identity of the built-in v8 policy profile.
///
/// # Panics
///
/// Panics only if the compile-time profile identity is changed to an invalid
/// Elements identity.
#[must_use]
pub fn default_v8_policy_profile() -> V6Identity {
    V6Identity::new(V8_DEFAULT_POLICY_PROFILE).expect("default policy profile is a valid identity")
}

const fn selected_level_decision(policy: GuardrailPolicy) -> GuardrailDecision {
    match policy {
        GuardrailPolicy::Informational => GuardrailDecision::Allow,
        GuardrailPolicy::Advisory => GuardrailDecision::Advise,
        GuardrailPolicy::Required => GuardrailDecision::Require,
        GuardrailPolicy::Blocking => GuardrailDecision::Block,
    }
}

fn condition_holds(
    condition: V8GuardrailCondition,
    context: &V8GuardrailContext,
    candidate_ids: &[V6Identity],
    candidates_truncated: bool,
) -> bool {
    match condition {
        V8GuardrailCondition::DestructiveTargetNotExact => {
            context.operation.is_some_and(V8Operation::is_destructive)
                && (candidates_truncated
                    || candidate_ids.len() != 1
                    || context.target_identity.as_ref() != candidate_ids.first())
        }
        V8GuardrailCondition::IdentityCollision => context.identity_collision,
        V8GuardrailCondition::ProtectedAcceptedHistory => context.protected_accepted_history,
        V8GuardrailCondition::RequiredBoundaryViolation => context.required_boundary_violation,
        V8GuardrailCondition::StructurallyImpossible => context.structurally_impossible,
        V8GuardrailCondition::ReviewRequired => context.review_required,
    }
}

/// Evaluate policy after correspondence.  No lifecycle, finding, evidence,
/// or confidence value is inspected or changed here.
///
/// # Panics
///
/// Panics only if an advertised compile-time profile identity is invalid.
#[must_use]
pub fn evaluate_v8_guardrail(
    profile: &V8GuardrailPolicyProfile,
    policy: GuardrailPolicy,
    context: &V8GuardrailContext,
    candidate_ids: &[V6Identity],
    candidates_truncated: bool,
) -> V8Guardrail {
    let matched_rule = profile
        .rules
        .iter()
        .find(|rule| condition_holds(rule.condition, context, candidate_ids, candidates_truncated));
    let (decision, reason) = matched_rule.map_or(
        (
            GuardrailDecision::Allow,
            "structured policy permits the operation",
        ),
        |rule| {
            let decision = match rule.effect {
                V8GuardrailEffect::Block => GuardrailDecision::Block,
                V8GuardrailEffect::SelectedPolicyLevel => selected_level_decision(policy),
            };
            (decision, rule.reason)
        },
    );
    V8Guardrail {
        decision,
        policy,
        policy_profile: V6Identity::new(profile.policy_profile)
            .expect("advertised policy profile identity is valid"),
        reason: reason.into(),
        severity: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_profile() -> &'static V8GuardrailPolicyProfile {
        &v8_guardrail_policy_profiles()[0]
    }

    fn evaluate(
        policy: GuardrailPolicy,
        context: &V8GuardrailContext,
        candidate_ids: &[V6Identity],
    ) -> V8Guardrail {
        evaluate_v8_guardrail(default_profile(), policy, context, candidate_ids, false)
    }

    #[test]
    fn lifecycle_and_virtual_root_facts_do_not_block() {
        let result = evaluate(
            GuardrailPolicy::Blocking,
            &V8GuardrailContext {
                operation: Some(V8Operation::Observe),
                ..V8GuardrailContext::default()
            },
            &[],
        );
        assert_eq!(result.decision, GuardrailDecision::Allow);
    }

    #[test]
    fn destructive_target_requires_exact_identity() {
        let result = evaluate(
            GuardrailPolicy::Blocking,
            &V8GuardrailContext {
                operation: Some(V8Operation::Delete),
                target_identity: Some(V6Identity::new("observed:one").unwrap()),
                ..V8GuardrailContext::default()
            },
            &[
                V6Identity::new("observed:one").unwrap(),
                V6Identity::new("observed:two").unwrap(),
            ],
        );
        assert_eq!(result.decision, GuardrailDecision::Block);

        let safe = evaluate(
            GuardrailPolicy::Blocking,
            &V8GuardrailContext {
                operation: Some(V8Operation::Delete),
                target_identity: Some(V6Identity::new("observed:file").unwrap()),
                ..V8GuardrailContext::default()
            },
            &[V6Identity::new("observed:file").unwrap()],
        );
        assert_eq!(safe.decision, GuardrailDecision::Allow);
    }

    #[test]
    fn advisory_text_is_not_a_policy_input() {
        let result = evaluate(
            GuardrailPolicy::Informational,
            &V8GuardrailContext::default(),
            &[],
        );
        assert_eq!(result.decision, GuardrailDecision::Allow);
    }

    #[test]
    fn explicit_blocking_classes_and_nonblocking_counterexamples_are_table_driven() {
        let cases = [
            (
                V8GuardrailContext {
                    identity_collision: true,
                    ..V8GuardrailContext::default()
                },
                GuardrailDecision::Block,
            ),
            (
                V8GuardrailContext {
                    protected_accepted_history: true,
                    ..V8GuardrailContext::default()
                },
                GuardrailDecision::Block,
            ),
            (
                V8GuardrailContext {
                    required_boundary_violation: true,
                    ..V8GuardrailContext::default()
                },
                GuardrailDecision::Block,
            ),
            (
                V8GuardrailContext {
                    structurally_impossible: true,
                    ..V8GuardrailContext::default()
                },
                GuardrailDecision::Block,
            ),
            (
                V8GuardrailContext {
                    review_required: true,
                    ..V8GuardrailContext::default()
                },
                GuardrailDecision::Block,
            ),
        ];
        for (context, expected) in cases {
            assert_eq!(
                evaluate(GuardrailPolicy::Blocking, &context, &[]).decision,
                expected
            );

            let counterexample = V8GuardrailContext::default();
            assert_eq!(
                evaluate(GuardrailPolicy::Blocking, &counterexample, &[]).decision,
                GuardrailDecision::Allow
            );
        }
    }

    #[test]
    fn hard_safety_cannot_be_downgraded_by_selected_policy_level() {
        let policies = [
            GuardrailPolicy::Informational,
            GuardrailPolicy::Advisory,
            GuardrailPolicy::Required,
            GuardrailPolicy::Blocking,
        ];
        let contexts = [
            V8GuardrailContext {
                operation: Some(V8Operation::Delete),
                target_identity: Some(V6Identity::new("observed:spoofed").unwrap()),
                ..V8GuardrailContext::default()
            },
            V8GuardrailContext {
                identity_collision: true,
                ..V8GuardrailContext::default()
            },
            V8GuardrailContext {
                protected_accepted_history: true,
                ..V8GuardrailContext::default()
            },
            V8GuardrailContext {
                required_boundary_violation: true,
                ..V8GuardrailContext::default()
            },
            V8GuardrailContext {
                structurally_impossible: true,
                ..V8GuardrailContext::default()
            },
        ];
        for policy in policies {
            for context in &contexts {
                let result = evaluate(
                    policy,
                    context,
                    &[V6Identity::new("observed:actual").unwrap()],
                );
                assert_eq!(
                    result.decision,
                    GuardrailDecision::Block,
                    "{policy:?}: {context:?}"
                );
            }
            let safe = evaluate(
                policy,
                &V8GuardrailContext {
                    operation: Some(V8Operation::Update),
                    target_identity: Some(V6Identity::new("observed:actual").unwrap()),
                    ..V8GuardrailContext::default()
                },
                &[V6Identity::new("observed:actual").unwrap()],
            );
            assert_eq!(safe.decision, GuardrailDecision::Allow, "{policy:?}");
        }
    }

    #[test]
    fn caller_cannot_deserialize_correspondence_derived_candidate_counts() {
        let input = serde_json::json!({
            "guardrail_context": {
                "operation": "delete",
                "target_identity": "observed:spoofed",
                "candidate_target_count": 1
            }
        });
        assert!(serde_json::from_value::<crate::V8ResolutionOptions>(input).is_err());
    }

    #[test]
    fn policy_table_is_stable_valid_and_keeps_hard_safety_blocking() {
        let profiles = v8_guardrail_policy_profiles();
        for profile in profiles {
            V6Identity::new(profile.policy_profile).expect("valid advertised profile identity");
            assert!(!profile.description.is_empty());
            assert_eq!(profile.rules.len(), 6);
            assert!(
                profile.rules[..5]
                    .iter()
                    .all(|rule| rule.effect == V8GuardrailEffect::Block)
            );
        }
        assert!(
            profiles
                .windows(2)
                .all(|pair| { pair[0].policy_profile < pair[1].policy_profile })
        );
        assert_eq!(
            v8_guardrail_policy_profile(&default_v8_policy_profile()),
            Some(&profiles[0])
        );
        assert_eq!(
            v8_guardrail_policy_profile(&V6Identity::new("policy:unknown").unwrap()),
            None
        );
    }

    #[test]
    fn identity_collision_is_a_hard_blocking_example() {
        let result = evaluate(
            GuardrailPolicy::Informational,
            &V8GuardrailContext {
                identity_collision: true,
                ..V8GuardrailContext::default()
            },
            &[],
        );
        assert_eq!(result.decision, GuardrailDecision::Block);
    }

    #[test]
    fn destructive_target_must_equal_the_single_correspondence_candidate() {
        let result = evaluate(
            GuardrailPolicy::Informational,
            &V8GuardrailContext {
                operation: Some(V8Operation::Update),
                target_identity: Some(V6Identity::new("observed:spoofed").unwrap()),
                ..V8GuardrailContext::default()
            },
            &[V6Identity::new("observed:actual").unwrap()],
        );
        assert_eq!(result.decision, GuardrailDecision::Block);
    }

    #[test]
    fn advertised_profiles_are_selectable_and_interpret_review_differently() {
        let profiles = v8_guardrail_policy_profiles();
        assert_eq!(profiles.len(), 2);
        assert!(
            profiles
                .windows(2)
                .all(|pair| { pair[0].policy_profile < pair[1].policy_profile })
        );
        let context = V8GuardrailContext {
            review_required: true,
            ..V8GuardrailContext::default()
        };
        assert_eq!(
            evaluate_v8_guardrail(
                &profiles[0],
                GuardrailPolicy::Advisory,
                &context,
                &[],
                false,
            )
            .decision,
            GuardrailDecision::Advise
        );
        assert_eq!(
            evaluate_v8_guardrail(
                &profiles[1],
                GuardrailPolicy::Advisory,
                &context,
                &[],
                false,
            )
            .decision,
            GuardrailDecision::Block
        );
    }

    #[test]
    fn working_proposed_and_greenfield_facts_are_not_blocking_inputs() {
        for operation in [Some(V8Operation::Observe), Some(V8Operation::Create), None] {
            let result = evaluate(
                GuardrailPolicy::Blocking,
                &V8GuardrailContext {
                    operation,
                    ..V8GuardrailContext::default()
                },
                &[],
            );
            assert_ne!(result.decision, GuardrailDecision::Block);
        }
    }
}
