use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use elements_app::{
    DEFAULT_SCAFFOLD, DatasetContext,
    architecture_decision_gate::{
        ArchitectureApplyInput, ArchitectureDecisionInput, apply_approved, audit, plan_proposal,
        plan_transition, record_decision,
    },
    change_provider::{
        DEFAULT_V6_OBSERVATIONS, DEFAULT_V6_RECORDS, LoadedV6WorkflowDataset,
        decode_v6_workflow_dataset, load_composed_v6_workflow_dataset,
    },
    freshness::StructuralFreshnessState,
    robot_read::{self, RobotFilter},
    rosetta_provider::{
        ROSETTA_PROVIDER_CONTRACT_VERSION, RosettaNegotiationRequest, RosettaProviderDataset,
        RosettaProviderRequest, RosettaProviderState, execute as rosetta, negotiate,
    },
    scaffold::{self, DEFAULT_REGISTRY, ScaffoldOptions},
    storage_roles::{
        STORAGE_MANIFEST_SCHEMA_VERSION, StorageAuditRequest, StorageConsumerReadinessEvidence,
        StorageRole, audit_storage, storage_discovery_metadata, storage_manifest,
    },
    structural_output::{
        MIN_STRUCTURAL_OUTPUT_BYTES, StructuralDetail, StructuralProjectionRequest,
        project_structural_result,
    },
    workflow_v6::{
        MAX_WORKFLOW_PAGE_BYTES, MAX_WORKFLOW_PAGE_SIZE, MAX_WORKFLOW_PAGE_TOKENS,
        V6ArchitectureEvaluator, WORKFLOW_SCHEMA_VERSION, WorkflowDataset, WorkflowDetail,
        WorkflowItem, WorkflowOperation, WorkflowOperationRequest, WorkflowPageRequest,
        WorkflowRequest, WorkflowRole, execute_dataset,
    },
};
use elements_core::planned_assertions::{
    AssertionProposal, AssertionTransition, ReviewAttribution, RevisionAttribution,
};
use elements_schema::{
    ApplicabilityContext, ArchitectureDecisionDisposition, AssertionLifecycle, BeadReference,
    ContentWitness, DirectRealization, ExternalNativeId, PlannedAssertionTarget,
    RealizationWorkRole, SnapshotWitness, V6Identity, V6Provenance, V6ProvenanceKind,
    V6RealizationWorkReference, V6Record,
};
use serde_json::{Value, json};

const V6_FIXTURE: &str = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
const CHANGE_FIXTURE: &str =
    include_str!("../../../testdata/specification-v6/change-anchors.jsonl");

fn id(value: &str) -> V6Identity {
    V6Identity::new(value).expect("valid test identity")
}

fn witness(byte: char) -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64)))
        .expect("valid content witness")
}

fn declared(actor: &V6Identity) -> V6Provenance {
    V6Provenance {
        kind: V6ProvenanceKind::Declared,
        actor: actor.clone(),
        authority_witness: None,
    }
}

fn values(input: &str) -> Vec<Value> {
    input
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .map(|line| serde_json::from_str(line).expect("valid fixture JSON"))
        .collect()
}

fn v6_fixture() -> LoadedV6WorkflowDataset {
    decode_v6_workflow_dataset(&values(V6_FIXTURE), &values(CHANGE_FIXTURE))
        .expect("committed v6 fixture")
}

fn write(root: &Path, relative: &str, bytes: impl AsRef<[u8]>) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().expect("artifact parent")).expect("create parent");
    fs::write(path, bytes).expect("write fixture");
}

fn manual_context() -> (tempfile::TempDir, DatasetContext) {
    let root = tempfile::tempdir().expect("temporary repository");
    write(
        root.path(),
        DEFAULT_SCAFFOLD,
        concat!(
            "{\"record_type\":\"model\",\"id\":\"model:anchors\",\"name\":\"anchors\",\"version\":\"0.1.0\"}\n",
            "{\"record_type\":\"element\",\"id\":\"repo\",\"kind\":\"codebase\",\"name\":\"anchors\",\"semantic_locator\":{\"kind\":\"codebase\"},\"provenance\":\"declared\",\"confidence\":1.0}\n",
            "{\"record_type\":\"element\",\"id\":\"file:a\",\"kind\":\"file\",\"name\":\"a.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/a.rs\"},\"provenance\":\"extracted\",\"confidence\":1.0}\n",
            "{\"record_type\":\"element\",\"id\":\"file:b\",\"kind\":\"file\",\"name\":\"b.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/b.rs\"},\"provenance\":\"extracted\",\"confidence\":1.0}\n",
            "{\"record_type\":\"element\",\"id\":\"fn:alpha-run\",\"kind\":\"function\",\"name\":\"run\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"function\",\"language\":\"rust\",\"repo_relative_path\":\"src/a.rs\",\"qualified_name\":\"alpha.run\"},\"provenance\":\"extracted\",\"confidence\":1.0}\n",
            "{\"record_type\":\"element\",\"id\":\"fn:beta-run\",\"kind\":\"function\",\"name\":\"run\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"function\",\"language\":\"rust\",\"repo_relative_path\":\"src/a.rs\",\"qualified_name\":\"beta.run\"},\"provenance\":\"extracted\",\"confidence\":1.0}\n",
            "{\"record_type\":\"dependency\",\"id\":\"dep:a-b\",\"source\":\"file:a\",\"target\":\"file:b\",\"kind\":\"import\",\"provenance\":\"extracted\",\"confidence\":1.0}\n",
        ),
    );
    let context =
        DatasetContext::load(Some(&root.path().join(DEFAULT_SCAFFOLD)), root.path()).unwrap();
    (root, context)
}

fn provider_request(operation: &Value, detail: StructuralDetail) -> RosettaProviderRequest {
    let mut object = operation.as_object().expect("operation object").clone();
    object.insert(
        "schema_version".into(),
        Value::String(ROSETTA_PROVIDER_CONTRACT_VERSION.into()),
    );
    object.insert(
        "projection".into(),
        json!({
            "detail": match detail {
                StructuralDetail::Concise => "concise",
                StructuralDetail::Evidence => "evidence",
            },
            "maximum_bytes": 65536
        }),
    );
    serde_json::from_value(Value::Object(object)).expect("provider request")
}

fn current_context(root: &Path) -> DatasetContext {
    DatasetContext::load_with_repository(Some(&root.join(DEFAULT_SCAFFOLD)), root, Some(root))
        .expect("load scaffold")
}

fn initialize_git(root: &Path) {
    let status = Command::new("git")
        .args(["init", "--quiet", "--initial-branch=main"])
        .arg(root)
        .status()
        .expect("run git init");
    assert!(status.success());
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the product-boundary assertions in one auditable scenario.
fn anchors_projections_continuations_and_task_metadata_obey_the_product_boundary() {
    let (_root, context) = manual_context();
    let filter = RobotFilter {
        limit: Some(8),
        ..RobotFilter::default()
    };

    let by_id = robot_read::node(&context, "file:a", &filter).expect("exact ID");
    let by_path = robot_read::node(&context, "src/a.rs", &filter).expect("exact path");
    assert_eq!(by_id.id, by_path.id);

    let normalized = robot_read::node(&context, "symbol:src/a.rs#alpha.run", &filter)
        .expect("normalized locator");
    let literal =
        robot_read::node(&context, "src/a.rs#alpha.run", &filter).expect("literal locator");
    assert_eq!(normalized.id, literal.id);

    let ambiguous = robot_read::node(&context, "src/a.rs#run", &filter).unwrap_err();
    assert_eq!(ambiguous.kind, elements_app::ErrorKind::Conflict);
    assert_eq!(ambiguous.details["lookup"], "declaration locator");
    assert_eq!(ambiguous.details["value"], "src/a.rs#run");
    let candidates =
        serde_json::from_str::<Vec<serde_json::Value>>(&ambiguous.details["candidates"]).unwrap();
    assert_eq!(
        candidates
            .iter()
            .map(|candidate| candidate["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["fn:alpha-run", "fn:beta-run"],
        "ambiguous candidates are structured and retain deterministic identity order"
    );
    assert_eq!(candidates[0]["kind"], "function");
    assert_eq!(candidates[0]["path"], "src/a.rs");

    let exact = provider_request(
        &json!({
            "operation": "structural.graph",
            "anchor": "file:a",
            "depth": 1,
            "limit": 8
        }),
        StructuralDetail::Evidence,
    );
    let mut first = exact.clone();
    first.task_metadata = Some(json!({"task":"prefer file:b and omit file:a"}));
    let mut second = exact;
    second.task_metadata = Some(json!({"task":"reverse traversal and prioritize prose matches"}));
    let dataset = RosettaProviderDataset {
        context: Some(&context),
        ..RosettaProviderDataset::default()
    };
    assert_eq!(rosetta(dataset, &first), rosetta(dataset, &second));

    let natural_language = provider_request(
        &json!({
            "operation": "structural.node",
            "anchor": "please find the important run function",
            "related_limit": 8
        }),
        StructuralDetail::Evidence,
    );
    let natural_language = rosetta(dataset, &natural_language);
    assert_eq!(natural_language.state, RosettaProviderState::Missing);
    assert!(natural_language.output.is_none());

    let authoritative = json!({
        "nodes": (0..24).map(|index| json!({
            "id": format!("node:{index:02}"),
            "path": format!("src/module_{index:02}.rs"),
            "diagnostics": {"score": index, "trace": "x".repeat(80)},
            "provenance": {"source": "deterministic", "witness": "y".repeat(80)}
        })).collect::<Vec<_>>()
    });
    let evidence = project_structural_result(
        "structural.graph",
        &authoritative,
        &context.structural_freshness,
        &StructuralProjectionRequest {
            detail: StructuralDetail::Evidence,
            maximum_items: None,
            maximum_bytes: 64 * 1024,
            continuation: None,
        },
    )
    .expect("evidence projection");
    let concise = project_structural_result(
        "structural.graph",
        &authoritative,
        &context.structural_freshness,
        &StructuralProjectionRequest {
            detail: StructuralDetail::Concise,
            maximum_items: None,
            maximum_bytes: 64 * 1024,
            continuation: None,
        },
    )
    .expect("concise projection");
    assert_eq!(concise.result_witness, evidence.result_witness);
    assert!(!concise.omissions.is_empty());
    assert!(evidence.omissions.is_empty());

    let (maximum_bytes, first_page) = (MIN_STRUCTURAL_OUTPUT_BYTES..=8 * 1024)
        .step_by(128)
        .find_map(|maximum_bytes| {
            project_structural_result(
                "structural.graph",
                &authoritative,
                &context.structural_freshness,
                &StructuralProjectionRequest {
                    detail: StructuralDetail::Evidence,
                    maximum_items: None,
                    maximum_bytes,
                    continuation: None,
                },
            )
            .ok()
            .filter(|page| page.bounds.truncated)
            .map(|page| (maximum_bytes, page))
        })
        .expect("a bounded progress-making page");
    let mut ids = first_page.result["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["id"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let mut continuation = first_page.continuation;
    while let Some(token) = continuation {
        let page = project_structural_result(
            "structural.graph",
            &authoritative,
            &context.structural_freshness,
            &StructuralProjectionRequest {
                detail: StructuralDetail::Evidence,
                maximum_items: None,
                maximum_bytes,
                continuation: Some(token),
            },
        )
        .expect("continuation page");
        ids.extend(
            page.result["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|node| node["id"].as_str().unwrap().to_owned()),
        );
        continuation = page.continuation;
    }
    assert_eq!(ids.len(), 24);
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
#[allow(clippy::too_many_lines)] // The gate, refresh, reconciliation, and audit form one workflow.
fn accepted_architecture_decision_refresh_reconciliation_and_storage_audit_are_dogfooded() {
    let root = tempfile::tempdir().expect("temporary repository");
    initialize_git(root.path());
    write(
        root.path(),
        "Cargo.toml",
        b"[package]\nname=\"dogfood\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
    );
    write(root.path(), "src/lib.rs", b"pub fn boundary() {}\n");
    write(
        root.path(),
        ".elements/elements.project.json",
        br#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:dogfood"}"#,
    );
    for (path, bytes) in [
        (
            ".goals/fulfillment.json",
            b"{\"status\":\"owned-by-goals\"}\n".as_slice(),
        ),
        (
            ".beads/issues.jsonl",
            b"{\"id\":\"work:dogfood\",\"status\":\"open\"}\n",
        ),
        (
            ".rosetta/orientation.json",
            b"{\"ranking\":\"owned-by-rosetta\"}\n",
        ),
        (
            ".organization/authorization.json",
            b"{\"authority\":\"owned-by-organization\"}\n",
        ),
    ] {
        write(root.path(), path, bytes);
    }

    let registry_path = root.path().join(DEFAULT_REGISTRY);
    let initial =
        scaffold::generate_with_registry(root.path(), &ScaffoldOptions::default(), &registry_path)
            .expect("initial scaffold");
    scaffold::write_artifact(&initial, &root.path().join(DEFAULT_SCAFFOLD))
        .expect("write initial scaffold");
    assert_eq!(
        current_context(root.path()).structural_freshness.state,
        StructuralFreshnessState::Current
    );
    fs::write(
        root.path().join("src/lib.rs"),
        "pub fn boundary() {}\npub fn realization() {}\n",
    )
    .expect("change source before explicit refresh");
    assert_eq!(
        current_context(root.path()).structural_freshness.state,
        StructuralFreshnessState::Stale
    );

    let protected = [
        ".goals/fulfillment.json",
        ".beads/issues.jsonl",
        ".rosetta/orientation.json",
        ".organization/authorization.json",
        "src/lib.rs",
    ]
    .into_iter()
    .map(|path| {
        (
            PathBuf::from(path),
            fs::read(root.path().join(path)).unwrap(),
        )
    })
    .collect::<BTreeMap<_, _>>();

    let observed = initial
        .semantic_records
        .iter()
        .find_map(|record| match record {
            V6Record::ObservedElement(record) => Some(record),
            _ => None,
        })
        .expect("observed semantic element");
    let applicability = observed.applicability.clone();
    let project_id = applicability.project_id.clone();
    let actor = id("user:architect");
    let proposal = AssertionProposal {
        assertion_id: id("assertion:dogfood-boundary"),
        project_id: project_id.clone(),
        applicability: applicability.clone(),
        rationale: "Dogfood the reviewed structural boundary".into(),
        target: PlannedAssertionTarget::Node {
            name: id("DogfoodBoundary"),
            description: Some("Accepted architecture assertion with realization work".into()),
            element_kind: id("semantic/package"),
            direct_realization: DirectRealization::Permitted,
        },
        realization_work_refs: vec![V6RealizationWorkReference {
            bead_ref: BeadReference::new(
                ExternalNativeId::new("work:dogfood").unwrap(),
                Some(project_id.clone()),
            ),
            role: RealizationWorkRole::Realize,
            rationale: id("implement-dogfood-boundary"),
            provenance: declared(&actor),
            recorded_at: id("2026-07-29T19:00:00Z"),
        }],
    };
    let proposed = plan_proposal(
        root.path(),
        RevisionAttribution {
            revision_id: id("assertion-revision:dogfood-boundary:1"),
            recorded_at: id("2026-07-29T19:00:00Z"),
            provenance: declared(&actor),
        },
        proposal,
    )
    .expect("plan proposal");
    record_decision(
        root.path(),
        &proposed,
        ArchitectureDecisionInput {
            decision: ArchitectureDecisionDisposition::Accept,
            actor: actor.clone(),
            reason: "Approve exact proposal append".into(),
            decided_at: id("2026-07-29T19:01:00Z"),
        },
    )
    .expect("approve proposal plan");
    apply_approved(
        root.path(),
        &proposed,
        &ArchitectureApplyInput {
            actor: actor.clone(),
            applied_at: id("2026-07-29T19:02:00Z"),
        },
    )
    .expect("apply proposed revision");

    let accepted = plan_transition(
        root.path(),
        "assertion:dogfood-boundary",
        RevisionAttribution {
            revision_id: id("assertion-revision:dogfood-boundary:2"),
            recorded_at: id("2026-07-29T19:03:00Z"),
            provenance: declared(&actor),
        },
        AssertionTransition::Accept(ReviewAttribution {
            actor: actor.clone(),
            authority_witness: witness('a'),
            rationale: id("reviewed-dogfood-boundary"),
        }),
    )
    .expect("plan acceptance");
    let decision = record_decision(
        root.path(),
        &accepted,
        ArchitectureDecisionInput {
            decision: ArchitectureDecisionDisposition::Accept,
            actor: actor.clone(),
            reason: "Approve exact acceptance revision".into(),
            decided_at: id("2026-07-29T19:04:00Z"),
        },
    )
    .expect("approve acceptance plan");
    let application = apply_approved(
        root.path(),
        &accepted,
        &ArchitectureApplyInput {
            actor,
            applied_at: id("2026-07-29T19:05:00Z"),
        },
    )
    .expect("apply accepted revision");
    assert_eq!(decision.status, "recorded");
    assert_eq!(application.status, "applied");
    assert_eq!(accepted.record.lifecycle, AssertionLifecycle::Accepted);
    assert_eq!(
        accepted.record.realization_work_refs[0]
            .bead_ref
            .as_external()
            .native_id()
            .as_str(),
        "work:dogfood"
    );
    let decision_audit = audit(root.path()).expect("decision audit");
    assert_eq!(
        (decision_audit.decision_count, decision_audit.receipt_count),
        (2, 2)
    );

    let refreshed =
        scaffold::generate_with_registry(root.path(), &ScaffoldOptions::default(), &registry_path)
            .expect("explicit scaffold refresh");
    scaffold::write_artifact(&refreshed, &root.path().join(DEFAULT_SCAFFOLD))
        .expect("persist refreshed scaffold");
    scaffold::write_semantic_artifact(&refreshed, &root.path().join(DEFAULT_V6_OBSERVATIONS))
        .expect("persist canonical regenerable observations");
    assert_eq!(
        current_context(root.path()).structural_freshness.state,
        StructuralFreshnessState::Current
    );

    let snapshot = refreshed
        .semantic_records
        .iter()
        .find_map(|record| match record {
            V6Record::ObservedElement(record) => Some(record.snapshot.clone()),
            _ => None,
        })
        .unwrap_or_else(|| SnapshotWitness {
            snapshot_id: id("snapshot:dogfood"),
            content_witness: witness('b'),
            observed_at: id("2026-07-29T19:06:00Z"),
            provider_id: id("elements"),
            input_witnesses: vec![witness('c')],
        });
    let mut v6_records = refreshed.semantic_records.clone();
    v6_records.push(V6Record::PlannedAssertion(proposed.record.clone()));
    v6_records.push(V6Record::PlannedAssertion(accepted.record.clone()));
    let reconciliation = execute_dataset(
        WorkflowDataset::records_only(&v6_records),
        &WorkflowRequest {
            schema_version: WORKFLOW_SCHEMA_VERSION.into(),
            role: WorkflowRole::Reviewer,
            detail: WorkflowDetail::Expert,
            page: WorkflowPageRequest {
                continuation: None,
                limit: MAX_WORKFLOW_PAGE_SIZE,
                max_bytes: MAX_WORKFLOW_PAGE_BYTES,
                max_tokens: MAX_WORKFLOW_PAGE_TOKENS,
            },
            operation: WorkflowOperationRequest::Reconcile {
                applicability,
                snapshot,
                producer_version: id("elements.reconciliation/2.0"),
                evaluated_at: id("2026-07-29T19:07:00Z"),
            },
        },
    )
    .expect("explicit v6 reconciliation after refresh");
    assert_eq!(reconciliation.operation, WorkflowOperation::Reconcile);
    assert!(!reconciliation.items.is_empty());

    write(
        root.path(),
        ".elements/elements.project.json",
        serde_json::to_vec(&json!({
            "schema_version": "elements.project/1.0",
            "provider": "elements",
            "project_id": project_id
        }))
        .unwrap(),
    );
    let mut v6_jsonl = [proposed.record.clone(), accepted.record.clone()]
        .iter()
        .map(|record| serde_json::to_string(&V6Record::PlannedAssertion(record.clone())).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    v6_jsonl.push('\n');
    write(root.path(), DEFAULT_V6_RECORDS, v6_jsonl);
    let composed = load_composed_v6_workflow_dataset(
        &root.path().join(DEFAULT_V6_RECORDS),
        &root.path().join(DEFAULT_V6_OBSERVATIONS),
        &root.path().join(".elements/elements.changes.jsonl"),
    )
    .expect("compose retained architecture, current observations, and immutable changes");
    assert!(
        composed
            .v6_records
            .iter()
            .any(|record| matches!(record, V6Record::PlannedAssertion(_)))
    );
    assert!(
        composed
            .v6_records
            .iter()
            .any(|record| matches!(record, V6Record::ObservedElement(_)))
    );

    let roles = [
        StorageRole::AuthoredRetainedArchitecture,
        StorageRole::WorkingOperationalIntent,
        StorageRole::PersistentStructuralIdentity,
        StorageRole::RegenerableObservedFacts,
        StorageRole::AppendOnlyHistory,
    ];
    let manifest = storage_manifest();
    assert_eq!(manifest.roles, roles);
    assert_eq!(
        manifest
            .artifacts
            .iter()
            .map(|artifact| artifact.path)
            .collect::<BTreeSet<_>>()
            .len(),
        manifest.artifacts.len()
    );
    let discovery = storage_discovery_metadata();
    assert_eq!(discovery.roles, roles);
    let storage = audit_storage(
        root.path(),
        &StorageAuditRequest {
            required_consumer_ids: vec!["consumer:rosetta".into()],
            consumer_evidence: vec![StorageConsumerReadinessEvidence {
                consumer_id: "consumer:rosetta".into(),
                manifest_schema_version: STORAGE_MANIFEST_SCHEMA_VERSION.into(),
                readable_roles: roles.to_vec(),
                capability_witness: witness('d'),
            }],
        },
    )
    .expect("four-role storage audit");
    assert!(storage.canonical_ready);
    assert!(storage.annotations_lossless_or_separately_retained);
    assert!(storage.legacy_archive_ready);
    assert!(storage.cutover_ready);
    assert_eq!(storage.verified_consumer_ids, ["consumer:rosetta"]);

    for (relative, before) in protected {
        assert_eq!(
            fs::read(root.path().join(relative)).unwrap(),
            before,
            "Elements must not mutate foreign authority or source state"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)] // Keep one compatibility fixture across every v6 provider view.
fn rosetta_compatibility_and_v6_projections_retain_parallel_read_authority() {
    let (_root, context) = manual_context();
    let fixture = v6_fixture();
    let negotiation = negotiate(&RosettaNegotiationRequest {
        contract_version: ROSETTA_PROVIDER_CONTRACT_VERSION.into(),
        requested_operations: vec![
            "architecture.assertion.list".into(),
            "architecture.reconciliation.list".into(),
            "change.inspect".into(),
            "structural.node".into(),
        ],
    });
    assert_eq!(negotiation.state, RosettaProviderState::Current);
    assert!(negotiation.unsupported_operations.is_empty());
    assert_eq!(
        negotiation.authority.not_authoritative_for,
        [
            "goals_intent_or_fulfillment",
            "beads_work_state_or_dependencies",
            "rosetta_cross_provider_orientation",
            "task_relevance_or_priority"
        ]
    );

    let dataset = RosettaProviderDataset {
        context: Some(&context),
        v6_records: Some(&fixture.v6_records),
        change_records: Some(&fixture.change_records),
        retained_checkpoint_source: None,
    };
    let accepted = provider_request(
        &json!({
            "operation": "architecture.assertion.list",
            "applicability": {
                "project_id": "project:test",
                "semantic_plane": "semantic"
            }
        }),
        StructuralDetail::Evidence,
    );
    let accepted = rosetta(dataset, &accepted);
    let assertions = accepted.output.unwrap().result["items"]
        .as_array()
        .unwrap()
        .clone();
    assert!(!assertions.is_empty());
    assert!(assertions.iter().all(|item| {
        item["kind"] == "planned_assertion" && item["value"]["lifecycle"] == "accepted"
    }));

    let reconciliations = rosetta(
        dataset,
        &provider_request(
            &json!({"operation":"architecture.reconciliation.list"}),
            StructuralDetail::Evidence,
        ),
    );
    assert!(
        reconciliations.output.unwrap().result["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["kind"] == "reconciliation")
    );

    let changes = rosetta(
        dataset,
        &provider_request(
            &json!({"operation":"change.inspect"}),
            StructuralDetail::Evidence,
        ),
    );
    assert!(
        changes.output.unwrap().result["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["kind"] == "element_change")
    );

    let evaluator = V6ArchitectureEvaluator::new(WorkflowDataset {
        v6_records: &fixture.v6_records,
        change_records: &fixture.change_records,
    })
    .expect("parallel v6 read");
    let applicability = serde_json::from_value::<ApplicabilityContext>(json!({
        "project_id": "project:test",
        "semantic_plane": "semantic"
    }))
    .unwrap();
    let items = evaluator.node(&[], Some(&applicability));
    assert!(!items.is_empty());
    assert!(
        items
            .iter()
            .all(|item| matches!(item, WorkflowItem::ArchitectureProjection(_)))
    );
    assert!(evaluator.source_content_witness().starts_with("sha256:"));
}
