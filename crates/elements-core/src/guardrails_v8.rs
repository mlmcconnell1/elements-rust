//! Structured, post-correspondence guardrails for Specification 8.
//!
//! Guardrails are deliberately independent from correspondence findings.  A
//! match is evidence and never becomes permission merely because a policy was
//! selected.

use elements_schema::{GuardrailDecision, GuardrailPolicy, V6Identity, V8Guardrail};
use serde::{Deserialize, Serialize};

pub const V8_DEFAULT_POLICY_PROFILE: &str = "elements.policy.specification-8.default/1.0";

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
    pub candidate_target_count: usize,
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

fn level(policy: GuardrailPolicy) -> u8 {
    match policy {
        GuardrailPolicy::Informational => 0,
        GuardrailPolicy::Advisory => 1,
        GuardrailPolicy::Required => 2,
        GuardrailPolicy::Blocking => 3,
    }
}

fn decision_for(policy: GuardrailPolicy, blocking: bool, requiring: bool) -> GuardrailDecision {
    if blocking && level(policy) >= 3 {
        GuardrailDecision::Block
    } else if (blocking || requiring) && level(policy) >= 2 {
        GuardrailDecision::Require
    } else if (blocking || requiring) && level(policy) >= 1 {
        GuardrailDecision::Advise
    } else {
        GuardrailDecision::Allow
    }
}

/// Evaluate policy after correspondence.  No lifecycle, finding, evidence,
/// or confidence value is inspected or changed here.
#[must_use]
pub fn evaluate_v8_guardrail(policy: GuardrailPolicy, context: &V8GuardrailContext) -> V8Guardrail {
    let exact_target_missing = context.operation.is_some_and(V8Operation::is_destructive)
        && (context.target_identity.is_none() || context.candidate_target_count != 1);
    let blocking = exact_target_missing
        || context.identity_collision
        || context.protected_accepted_history
        || context.required_boundary_violation
        || context.structurally_impossible;
    let requiring = context.review_required;
    let reason = if exact_target_missing {
        "destructive operation requires one exact target identity"
    } else if context.identity_collision {
        "identity collision requires disambiguation"
    } else if context.protected_accepted_history {
        "protected accepted history cannot be changed by this operation"
    } else if context.required_boundary_violation {
        "configured required boundary would be crossed"
    } else if context.structurally_impossible {
        "requested structural change cannot be represented safely"
    } else if context.review_required {
        "selected policy requires review"
    } else {
        "structured policy permits the operation"
    };
    V8Guardrail {
        decision: decision_for(policy, blocking, requiring),
        policy,
        policy_profile: default_v8_policy_profile(),
        reason: reason.into(),
        severity: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_and_virtual_root_facts_do_not_block() {
        let result = evaluate_v8_guardrail(
            GuardrailPolicy::Blocking,
            &V8GuardrailContext {
                operation: Some(V8Operation::Observe),
                ..V8GuardrailContext::default()
            },
        );
        assert_eq!(result.decision, GuardrailDecision::Allow);
    }

    #[test]
    fn destructive_target_requires_exact_identity() {
        let result = evaluate_v8_guardrail(
            GuardrailPolicy::Blocking,
            &V8GuardrailContext {
                operation: Some(V8Operation::Delete),
                candidate_target_count: 2,
                ..V8GuardrailContext::default()
            },
        );
        assert_eq!(result.decision, GuardrailDecision::Block);

        let safe = evaluate_v8_guardrail(
            GuardrailPolicy::Blocking,
            &V8GuardrailContext {
                operation: Some(V8Operation::Delete),
                target_identity: Some(V6Identity::new("observed:file").unwrap()),
                candidate_target_count: 1,
                ..V8GuardrailContext::default()
            },
        );
        assert_eq!(safe.decision, GuardrailDecision::Allow);
    }

    #[test]
    fn advisory_text_is_not_a_policy_input() {
        let result = evaluate_v8_guardrail(
            GuardrailPolicy::Informational,
            &V8GuardrailContext::default(),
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
                GuardrailDecision::Require,
            ),
        ];
        for (context, expected) in cases {
            assert_eq!(
                evaluate_v8_guardrail(GuardrailPolicy::Blocking, &context).decision,
                expected
            );
        }
    }

    #[test]
    fn working_proposed_and_greenfield_facts_are_not_blocking_inputs() {
        for operation in [Some(V8Operation::Observe), Some(V8Operation::Create), None] {
            let result = evaluate_v8_guardrail(
                GuardrailPolicy::Blocking,
                &V8GuardrailContext {
                    operation,
                    ..V8GuardrailContext::default()
                },
            );
            assert_ne!(result.decision, GuardrailDecision::Block);
        }
    }
}
