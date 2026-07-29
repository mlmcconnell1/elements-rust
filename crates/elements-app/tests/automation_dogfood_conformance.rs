use std::{fs, path::Path};

use elements_app::{
    automation_machine::{
        AUTOMATION_MACHINE_CONTRACT_VERSION, AutomationDelegationInput, AutomationMachineOperation,
        AutomationMachineRequest, AutomationMachineResponse, ExecutorReceiptInput,
        ExecutorValidationInput, GovernedMutationRequest, GovernedReversalRequest,
        GovernedRunRequest, PlannedAssertionProposal, PlannedAssertionTransition,
        PlannedReviewAttribution, PlannedRevisionAttribution, execute,
    },
    change_provider::DEFAULT_V6_RECORDS,
    decision_ledger::{
        DecisionLedgerFamily, DecisionLedgerMutation, DecisionLedgerProjection,
        DecisionLedgerQuery, DecisionLedgerRecordWitness, ReceiptRelation, RecordedAttribution,
        RecordedReview,
    },
    delegation_validation::{DelegatedRole, ResolvedScopeProject, ScopeResolutionStatus},
    planned_assertion_workflow::DEFAULT_PLANNED_ASSERTION_STORE,
    policy_catalog::{AutomationPolicyCatalog, AutomationProfile},
    profile_selection::{
        DEFAULT_PROFILE_SELECTION_STORE, ProfileSelectionMutation, apply_profile_selection_preview,
        preview_set_profile, target_for_profile,
    },
    risk_classification::{
        ActionRiskFacts, ArchitectureEffect, FactStatus, ImpactFacts, MutationKind, PublicSurface,
        RelationshipVocabularyEffect, ReversalSupport, ScopeEffect,
    },
};
use elements_schema::{
    AUTOMATION_DELEGATION_SCHEMA_VERSION, ApplicabilityContext, AutomationActionClass,
    AutomationActor, AutomationActorKind, AutomationDelegationRevision,
    AutomationDelegationWitness, AutomationEvidence, AutomationEvidenceFreshness,
    AutomationEvidenceKind, AutomationGovernanceRecord, AutomationImpactMetric, AutomationProducer,
    AutomationRelationshipVocabularyAuthority, AutomationReview, AutomationReviewDecision,
    AutomationReviewMode, AutomationRevision, AutomationRiskSeverity, AutomationScope,
    ContentWitness, DelegationAuthorityKind, DelegationValidationOutcome,
    ElementsDelegationValidation, ExternalDelegationAssertion, ProjectId, V6Identity, V6Provenance,
    V6ProvenanceKind, compute_automation_content_witness,
};
use serde_json::{Value, json};

const EVALUATED_AT: &str = "2026-07-29T00:00:00Z";

fn id(value: &str) -> V6Identity {
    V6Identity::new(value).unwrap()
}

fn witness(byte: char) -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
}

fn actor(value: &str) -> AutomationActor {
    AutomationActor {
        actor_id: id(value),
        kind: AutomationActorKind::Agent,
        display_name: None,
    }
}

fn producer() -> AutomationProducer {
    AutomationProducer {
        tool_id: id("tool:automation-dogfood-test"),
        tool_version: id("version:1"),
        model_id: None,
        session_id: Some(id("session:automation-dogfood-test")),
    }
}

fn attribution(actor: &AutomationActor) -> RecordedAttribution {
    RecordedAttribution {
        actor: actor.clone(),
        producer: producer(),
        occurred_at: id(EVALUATED_AT),
    }
}

fn applicability(project_id: &V6Identity) -> ApplicabilityContext {
    serde_json::from_value(json!({
        "project_id": project_id.as_str(),
        "semantic_plane": "semantic"
    }))
    .unwrap()
}

fn reviewed_delegation(
    project_id: &V6Identity,
    subject: &AutomationActor,
) -> AutomationDelegationRevision {
    let catalog = AutomationPolicyCatalog::shipped(project_id).unwrap();
    let policy = catalog
        .expand_profile(AutomationProfile::Solo)
        .unwrap()
        .policy;
    let assertion_witness = witness('a');
    let mut record = AutomationGovernanceRecord::Delegation(AutomationDelegationRevision {
        schema_version: AUTOMATION_DELEGATION_SCHEMA_VERSION.into(),
        record_type: "automation_delegation_revision".into(),
        revision: AutomationRevision {
            stable_id: id("delegation:automation-dogfood"),
            revision_id: id("delegation-revision:automation-dogfood:1"),
            revision: 1,
            previous_revision_id: None,
            previous_content_witness: None,
            recorded_at: id("2026-07-28T23:02:00Z"),
            recorded_by: actor("agent:delegation-issuer"),
            producer: producer(),
            content_witness: witness('0'),
        },
        project_id: project_id.clone(),
        subject: subject.clone(),
        authority: ExternalDelegationAssertion {
            authority_kind: DelegationAuthorityKind::ExternallyAsserted,
            issuer: actor("agent:delegation-issuer"),
            issued_at: id("2026-07-28T23:00:00Z"),
            assertion_witness: assertion_witness.clone(),
        },
        permitted_actions: vec![AutomationActionClass::PlannedArchitecture],
        scopes: vec![AutomationScope::Project {
            project_id: project_id.clone(),
        }],
        maximum_risk: AutomationRiskSeverity::Critical,
        maximum_impact: 128,
        self_approval: true,
        review_mode: AutomationReviewMode::SameActor,
        quorum: 0,
        policy_constraints: vec![elements_schema::AutomationPolicyWitness {
            policy_id: policy.policy_id.clone(),
            revision_id: policy.revision.revision_id.clone(),
            content_witness: policy.revision.content_witness.clone(),
        }],
        expires_at: id("2026-07-29T01:00:00Z"),
        revoked_at: None,
        validation: ElementsDelegationValidation {
            validator: producer(),
            validated_at: id("2026-07-28T23:01:00Z"),
            outcome: DelegationValidationOutcome::Valid,
            validation_codes: vec![id("delegation:externally-validated")],
            input_witness: assertion_witness,
        },
    });
    let content_witness = compute_automation_content_witness(&record).unwrap();
    let AutomationGovernanceRecord::Delegation(delegation) = &mut record else {
        unreachable!()
    };
    delegation.revision.content_witness = content_witness;
    let AutomationGovernanceRecord::Delegation(delegation) = record else {
        unreachable!()
    };
    delegation
}

fn delegation_witness(delegation: &AutomationDelegationRevision) -> AutomationDelegationWitness {
    AutomationDelegationWitness {
        delegation_id: delegation.revision.stable_id.clone(),
        revision_id: delegation.revision.revision_id.clone(),
        assertion_witness: delegation.authority.assertion_witness.clone(),
        content_witness: delegation.revision.content_witness.clone(),
    }
}

fn restamp_delegation(delegation: &mut AutomationDelegationRevision) {
    delegation.revision.content_witness = witness('0');
    delegation.revision.content_witness = compute_automation_content_witness(
        &AutomationGovernanceRecord::Delegation(delegation.clone()),
    )
    .unwrap();
}

fn risk_facts(mutation: MutationKind) -> ActionRiskFacts {
    ActionRiskFacts {
        mutation,
        record_status: FactStatus::Current,
        relationship_vocabulary: RelationshipVocabularyEffect::None,
        relationship_type_id: None,
        relationship_vocabulary_authority: AutomationRelationshipVocabularyAuthority::NotApplicable,
        architecture: ArchitectureEffect::None,
        architecture_status: FactStatus::Current,
        scope_effect: ScopeEffect::SameScope,
        public_surface: PublicSurface::Internal,
        sensitive_boundaries: Vec::new(),
        ambiguity_status: FactStatus::Current,
        impact: ImpactFacts {
            metric: AutomationImpactMetric::AffectedElements,
            affected_element_ids: vec![id("assertion:automation-dogfood")],
            affected_count: 1,
            status: FactStatus::Current,
            content_witness: witness('b'),
        },
        reversal: ReversalSupport::Available,
        explicit_exception_codes: Vec::new(),
    }
}

fn persist_solo_profile(repository: &Path, project_id: &V6Identity) {
    let catalog = AutomationPolicyCatalog::shipped(project_id).unwrap();
    let preview = preview_set_profile(
        &repository.join(DEFAULT_PROFILE_SELECTION_STORE),
        &catalog,
        project_id,
        target_for_profile(&catalog, AutomationProfile::Solo).unwrap(),
        ProfileSelectionMutation {
            revision_id: id("profile-selection-revision:automation-dogfood:1"),
            expected_current: None,
            recorded_at: id("2026-07-28T23:30:00Z"),
            actor: actor("agent:automation-dogfood"),
            producer: producer(),
            reason: "select the repository dogfood profile".into(),
        },
    )
    .unwrap();
    let applied = apply_profile_selection_preview(
        &repository.join(DEFAULT_PROFILE_SELECTION_STORE),
        &catalog,
        &preview,
        false,
    )
    .unwrap();
    assert_eq!(applied.status, "applied");
}

#[allow(clippy::too_many_lines)] // Keeping the complete public wire fixture auditable in one place.
fn base_request() -> GovernedRunRequest {
    let project_id = id("project:automation-dogfood");
    let proposer = actor("agent:automation-dogfood");
    let delegation = reviewed_delegation(&project_id, &proposer);
    let exact_delegation = delegation_witness(&delegation);
    let planned_scope = AutomationScope::PlannedElement {
        planned_element_id: id("assertion:automation-dogfood"),
    };
    let evidence = [
        AutomationEvidenceKind::Architecture,
        AutomationEvidenceKind::ChangeContract,
        AutomationEvidenceKind::Delegation,
    ]
    .into_iter()
    .enumerate()
    .map(|(index, kind)| AutomationEvidence {
        evidence_id: id(&format!("evidence:automation-dogfood:{index}")),
        kind,
        source: id("source:automation-dogfood"),
        content_witness: witness('e'),
        observed_at: id(EVALUATED_AT),
        freshness: AutomationEvidenceFreshness::Current,
    })
    .collect::<Vec<_>>();
    let evidence_ids = evidence
        .iter()
        .map(|item| item.evidence_id.clone())
        .collect();
    GovernedRunRequest {
        project_id: project_id.clone(),
        evaluated_at: id(EVALUATED_AT),
        run_id: id("run:automation-dogfood"),
        action_id: id("action:automation-dogfood"),
        mutation: GovernedMutationRequest::PlannedProposal {
            attribution: PlannedRevisionAttribution {
                revision_id: id("assertion-revision:automation-dogfood:1"),
                recorded_at: id(EVALUATED_AT),
                provenance: V6Provenance {
                    kind: V6ProvenanceKind::Declared,
                    actor: proposer.actor_id.clone(),
                    authority_witness: None,
                },
            },
            proposal: PlannedAssertionProposal {
                assertion_id: id("assertion:automation-dogfood"),
                project_id: ProjectId::new(project_id.to_string()).unwrap(),
                applicability: applicability(&project_id),
                rationale: "safe public-machine dogfood proposal".into(),
                target: serde_json::from_value(json!({
                    "kind": "node",
                    "name": "Automation dogfood",
                    "element_kind": "semantic/package",
                    "direct_realization": "required"
                }))
                .unwrap(),
                realization_work_refs: Vec::new(),
            },
        },
        profile_override: None,
        delegation_lifetime_seconds: 7_200,
        evidence,
        evidence_ids,
        facts: risk_facts(MutationKind::Create),
        delegation: AutomationDelegationInput {
            delegation: delegation.clone(),
            current_delegation_head: exact_delegation.clone(),
            expected_delegation: exact_delegation,
            trusted_validation: delegation.validation.clone(),
            canonical_scope_state: Vec::new(),
            resolved_scope_projects: vec![ResolvedScopeProject {
                scope: planned_scope,
                project_id: project_id.clone(),
                status: ScopeResolutionStatus::Current,
                resolution_witness: witness('c'),
            }],
            consumed_replay_witnesses: Vec::new(),
            reserved_replay_witness: None,
            delegated_role: DelegatedRole::Proposer,
        },
        apply_delegation: None,
        decision_mutation: DecisionLedgerMutation {
            stable_id: id("decision:automation-dogfood"),
            revision_id: id("decision-revision:automation-dogfood:1"),
            expected_current: None,
            recorded_at: id("2026-07-29T00:01:00Z"),
            recorded_by: proposer.clone(),
            producer: producer(),
        },
        receipt: None,
        proposer: attribution(&proposer),
        authority_reviews: Vec::new(),
        reviews: Vec::new(),
        applier: Some(attribution(&proposer)),
        queue_group_id: None,
        validation: ExecutorValidationInput {
            validation_id: id("validation:automation-dogfood"),
            source: id("source:workflow-v6"),
            observed_at: id(EVALUATED_AT),
            producer: producer(),
            applicability: applicability(&project_id),
        },
        focus: elements_app::automation_executor::ExecutorFocus::Audit,
        interaction: elements_app::automation_executor::ExecutorInteraction::ConfirmBeforeApply,
        interaction_confirmation: None,
        rationale_code: id("rationale:automation-dogfood"),
        rationale: "prove the safe public machine workflow".into(),
        dry_run: true,
        cancellation_requested: false,
        cancellation_witness: None,
        expected_plan_witness: None,
    }
}

fn execute_run(
    repository: &Path,
    request_id: &str,
    request: GovernedRunRequest,
) -> AutomationMachineResponse {
    execute(
        repository,
        &AutomationMachineRequest {
            contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
            request_id: id(request_id),
            operation: AutomationMachineOperation::Run {
                request: Box::new(request),
            },
        },
    )
    .unwrap()
}

fn reviewed_preview(
    repository: &Path,
    mut request: GovernedRunRequest,
    label: &str,
    receipt_recorded_at: &str,
    idempotency_byte: char,
) -> (GovernedRunRequest, AutomationMachineResponse) {
    let initial = execute_run(
        repository,
        &format!("request:{label}:initial-preview"),
        request.clone(),
    );
    let risk_witness = ContentWitness::new(
        initial.data["review_context"]["risk_preflight_witness"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
    .unwrap();
    let proposal_witness = ContentWitness::new(
        initial.data["review_context"]["proposal_witness"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
    .unwrap();
    let proposer = request.proposer.actor.clone();
    let reviewer = if label == "automation-dogfood-reversal" {
        actor("human:automation-dogfood-reviewer")
    } else {
        proposer.clone()
    };
    request.authority_reviews = vec![AutomationReview {
        review_id: id(&format!("review:{label}:authority")),
        reviewer: reviewer.clone(),
        decision: AutomationReviewDecision::Approved,
        reviewed_at: request.evaluated_at.clone(),
        rationale: "approved the exact risk preflight".into(),
        decision_witness: risk_witness,
    }];
    request.reviews = vec![RecordedReview {
        review: AutomationReview {
            review_id: id(&format!("review:{label}:decision")),
            reviewer,
            decision: AutomationReviewDecision::Approved,
            reviewed_at: request.evaluated_at.clone(),
            rationale: "approved the exact decision proposal".into(),
            decision_witness: proposal_witness.clone(),
        },
        producer: producer(),
    }];
    request.receipt = Some(ExecutorReceiptInput {
        mutation: DecisionLedgerMutation {
            stable_id: id(&format!("receipt:{label}")),
            revision_id: id(&format!("receipt-revision:{label}:1")),
            expected_current: None,
            recorded_at: id(receipt_recorded_at),
            recorded_by: proposer,
            producer: producer(),
        },
        relation: ReceiptRelation::Initial,
        idempotency_key: witness(idempotency_byte),
        rationale_code: id(&format!("rationale:{label}:receipt")),
        rationale: "retain exact dogfood execution evidence".into(),
    });
    request.interaction = elements_app::automation_executor::ExecutorInteraction::PolicyOnly;
    request.interaction_confirmation = Some(witness('d'));
    let reviewed_preview_response = execute_run(
        repository,
        &format!("request:{label}:reviewed-preview"),
        request.clone(),
    );
    assert_eq!(reviewed_preview_response.data["state"], "automatic_action");
    (request, reviewed_preview_response)
}

fn admit_apply(
    mut request: GovernedRunRequest,
    preview: &AutomationMachineResponse,
) -> GovernedRunRequest {
    request.expected_plan_witness = Some(
        ContentWitness::new(preview.data["plan_witness"].as_str().unwrap().to_owned()).unwrap(),
    );
    request.dry_run = false;
    let mut apply_delegation = request.delegation.clone();
    apply_delegation.reserved_replay_witness = Some(
        ContentWitness::new(
            preview.data["review_context"]["replay_witness"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
        .unwrap(),
    );
    request.apply_delegation = Some(apply_delegation);
    request
}

fn witness_from(value: &Value) -> DecisionLedgerRecordWitness {
    serde_json::from_value(value.clone()).unwrap()
}

#[test]
#[allow(clippy::too_many_lines)]
fn public_machine_dogfood_run_is_auditable_retriable_and_reviewedly_reversible() {
    let root = tempfile::tempdir().unwrap();
    let architecture = root.path().join(DEFAULT_V6_RECORDS);
    fs::create_dir_all(architecture.parent().unwrap()).unwrap();
    fs::write(&architecture, b"").unwrap();
    persist_solo_profile(root.path(), &id("project:automation-dogfood"));

    let (request, preview) = reviewed_preview(
        root.path(),
        base_request(),
        "automation-dogfood",
        "2026-07-29T00:02:00Z",
        '9',
    );
    let apply_request = admit_apply(request, &preview);
    let applied = execute_run(
        root.path(),
        "request:automation-dogfood:apply",
        apply_request.clone(),
    );
    assert_eq!(applied.data["state"], "complete");
    let original_bundle = witness_from(&applied.data["decision_bundle"]);
    let original_receipt = witness_from(&applied.data["receipt"]);

    let intent_path = root.path().join(DEFAULT_PLANNED_ASSERTION_STORE);
    let intent_after_apply = fs::read(&intent_path).unwrap();
    let retried = execute_run(
        root.path(),
        "request:automation-dogfood:retry",
        apply_request,
    );
    assert_eq!(retried.data, applied.data);
    assert_eq!(fs::read(&intent_path).unwrap(), intent_after_apply);

    let decision_query = execute(
        root.path(),
        &AutomationMachineRequest {
            contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
            request_id: id("request:automation-dogfood:decision-query"),
            operation: AutomationMachineOperation::DecisionQuery {
                query: DecisionLedgerQuery {
                    family: Some(DecisionLedgerFamily::DecisionBundle),
                    stable_id: Some(original_bundle.stable_id.clone()),
                    projection: DecisionLedgerProjection::Full,
                    ..DecisionLedgerQuery::default()
                },
            },
        },
    )
    .unwrap();
    let decision = &decision_query.data["items"][0]["canonical"];
    assert_eq!(
        decision["revision"]["stable_id"],
        original_bundle.stable_id.as_str()
    );
    assert_eq!(decision["profile"]["source"], "repository_selection");
    assert!(decision["profile"]["repository_selection"].is_object());
    assert_eq!(decision["decisions"].as_array().unwrap().len(), 1);
    assert!(!decision["reviews"].as_array().unwrap().is_empty());

    let receipt_query = execute(
        root.path(),
        &AutomationMachineRequest {
            contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
            request_id: id("request:automation-dogfood:receipt-query"),
            operation: AutomationMachineOperation::ReceiptQuery {
                query: DecisionLedgerQuery {
                    family: Some(DecisionLedgerFamily::ExecutionReceipt),
                    stable_id: Some(original_receipt.stable_id.clone()),
                    projection: DecisionLedgerProjection::Full,
                    ..DecisionLedgerQuery::default()
                },
            },
        },
    )
    .unwrap();
    let receipt = &receipt_query.data["items"][0]["canonical"];
    assert_eq!(
        receipt["revision"]["stable_id"],
        original_receipt.stable_id.as_str()
    );
    assert!(
        receipt["validations"]
            .as_array()
            .is_some_and(|values| !values.is_empty())
    );
    assert!(receipt["architecture_context_after"].is_string());
    assert_eq!(receipt["outcome"], "complete");

    let mut acceptance = base_request();
    acceptance.run_id = id("run:automation-dogfood-acceptance");
    acceptance.action_id = id("action:automation-dogfood-acceptance");
    acceptance.mutation = GovernedMutationRequest::PlannedTransition {
        assertion_id: id("assertion:automation-dogfood"),
        attribution: PlannedRevisionAttribution {
            revision_id: id("assertion-revision:automation-dogfood:2"),
            recorded_at: id("2026-07-29T00:03:00Z"),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: id("agent:automation-dogfood"),
                authority_witness: Some(witness('f')),
            },
        },
        transition: PlannedAssertionTransition::Accept {
            decision: PlannedReviewAttribution {
                actor: id("agent:automation-dogfood"),
                authority_witness: witness('f'),
                rationale: id("rationale:automation-dogfood:accept"),
            },
        },
    };
    acceptance.facts = risk_facts(MutationKind::Modify);
    acceptance.decision_mutation = DecisionLedgerMutation {
        stable_id: id("decision:automation-dogfood-acceptance"),
        revision_id: id("decision-revision:automation-dogfood-acceptance:1"),
        expected_current: None,
        recorded_at: id("2026-07-29T00:04:00Z"),
        recorded_by: actor("agent:automation-dogfood"),
        producer: producer(),
    };
    acceptance.validation.validation_id = id("validation:automation-dogfood-acceptance");
    acceptance.rationale_code = id("rationale:automation-dogfood-acceptance");
    acceptance.rationale = "review and accept the dogfood assertion".into();
    let (acceptance, acceptance_preview) = reviewed_preview(
        root.path(),
        acceptance,
        "automation-dogfood-acceptance",
        "2026-07-29T00:05:00Z",
        '8',
    );
    let accepted = execute_run(
        root.path(),
        "request:automation-dogfood:acceptance-apply",
        admit_apply(acceptance, &acceptance_preview),
    );
    assert_eq!(
        accepted.data["state"], "complete",
        "acceptance outcome: {}",
        accepted.data
    );

    let mut compensation = base_request();
    compensation.run_id = id("run:automation-dogfood-reversal");
    compensation.mutation = GovernedMutationRequest::PlannedTransition {
        assertion_id: id("assertion:automation-dogfood"),
        attribution: PlannedRevisionAttribution {
            revision_id: id("assertion-revision:automation-dogfood:3"),
            recorded_at: id("2026-07-29T00:06:00Z"),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: id("agent:automation-dogfood"),
                authority_witness: Some(witness('f')),
            },
        },
        transition: PlannedAssertionTransition::Withdraw {
            decision: PlannedReviewAttribution {
                actor: id("agent:automation-dogfood"),
                authority_witness: witness('f'),
                rationale: id("rationale:automation-dogfood:withdraw"),
            },
        },
    };
    compensation.facts = risk_facts(MutationKind::LifecycleWithdrawal);
    compensation.decision_mutation = DecisionLedgerMutation {
        stable_id: id("decision:automation-dogfood-reversal"),
        revision_id: id("decision-revision:automation-dogfood-reversal:1"),
        expected_current: None,
        recorded_at: id("2026-07-29T00:07:00Z"),
        recorded_by: actor("agent:automation-dogfood"),
        producer: producer(),
    };
    compensation.validation.validation_id = id("validation:automation-dogfood-reversal");
    compensation.applier = Some(attribution(&actor("agent:automation-dogfood-applier")));
    let mut compensation_delegation =
        reviewed_delegation(&compensation.project_id, &compensation.proposer.actor);
    compensation_delegation.revision.stable_id = id("delegation:automation-dogfood-reversal");
    compensation_delegation.revision.revision_id =
        id("delegation-revision:automation-dogfood-reversal:1");
    compensation_delegation.self_approval = false;
    compensation_delegation.review_mode = AutomationReviewMode::AnyReviewer;
    restamp_delegation(&mut compensation_delegation);
    let exact_compensation_delegation = delegation_witness(&compensation_delegation);
    compensation.delegation.delegation = compensation_delegation.clone();
    compensation.delegation.current_delegation_head = exact_compensation_delegation.clone();
    compensation.delegation.expected_delegation = exact_compensation_delegation;
    compensation.delegation.trusted_validation = compensation_delegation.validation.clone();
    compensation.rationale_code = id("rationale:automation-dogfood-reversal");
    compensation.rationale = "reviewed withdrawal of the dogfood assertion".into();

    let (compensation, compensation_preview) = reviewed_preview(
        root.path(),
        compensation,
        "automation-dogfood-reversal",
        "2026-07-29T00:08:00Z",
        '7',
    );
    let compensation = admit_apply(compensation, &compensation_preview);
    let reversal = GovernedReversalRequest {
        reversal_id: id("reversal:automation-dogfood"),
        original_decision_bundle: original_bundle,
        original_receipt,
        compensation: compensation.clone(),
        applicability: applicability(&id("project:automation-dogfood")),
        rationale_code: id("rationale:automation-dogfood-reversal"),
        rationale: "reviewed compensation of the safe dogfood run".into(),
        git_advisory: None,
    };
    let intent_before_reversal = fs::read(&intent_path).unwrap();
    let reversal_preview = execute(
        root.path(),
        &AutomationMachineRequest {
            contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
            request_id: id("request:automation-dogfood:reversal-preview"),
            operation: AutomationMachineOperation::ReversalPreview {
                request: Box::new(reversal.clone()),
            },
        },
    )
    .unwrap();
    assert_eq!(
        fs::read(&intent_path).unwrap(),
        intent_before_reversal,
        "reversal preview remains mutation-free"
    );
    let preview_witness = ContentWitness::new(
        reversal_preview.data["preview_witness"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
    .unwrap();

    let apply_reversal_request = reversal;
    let apply_operation = || AutomationMachineOperation::ReversalApply {
        request: Box::new(apply_reversal_request.clone()),
        expected_preview_witness: preview_witness.clone(),
        dry_run: false,
    };
    let reversed = execute(
        root.path(),
        &AutomationMachineRequest {
            contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
            request_id: id("request:automation-dogfood:reversal-apply"),
            operation: apply_operation(),
        },
    )
    .unwrap();
    assert_eq!(reversed.data["state"], "applied");
    assert!(reversed.data["compensating_decision_bundle"].is_object());
    assert!(reversed.data["compensating_receipt"].is_object());
    let intent_after_reversal = fs::read(&intent_path).unwrap();
    assert_ne!(intent_after_reversal, intent_before_reversal);

    let reversal_retry = execute(
        root.path(),
        &AutomationMachineRequest {
            contract_version: AUTOMATION_MACHINE_CONTRACT_VERSION.into(),
            request_id: id("request:automation-dogfood:reversal-retry"),
            operation: apply_operation(),
        },
    )
    .unwrap();
    assert_eq!(reversal_retry.data, reversed.data);
    assert_eq!(fs::read(&intent_path).unwrap(), intent_after_reversal);
}
