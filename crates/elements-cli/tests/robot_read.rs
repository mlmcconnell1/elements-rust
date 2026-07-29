use std::{
    path::PathBuf,
    process::Command,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Instant,
};

static SELFHOST_CONTEXT_LOCK: Mutex<()> = Mutex::new(());

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn selfhost_context_guard() -> MutexGuard<'static, ()> {
    SELFHOST_CONTEXT_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn run(args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}
fn run_failure(args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .args(args)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    serde_json::from_slice(&output.stderr).unwrap()
}

#[test]
fn selfhost_context_tasks_are_deterministic_and_grounded() {
    let _guard = selfhost_context_guard();
    let fixture = root().join(".elements/elements.scaffold.jsonl");
    let fixture = fixture.to_str().unwrap();
    for focus in ["reconciliation", "scaffold", "session"] {
        let args = [
            fixture,
            "--robot-context",
            focus,
            "--scope=production",
            "--direction=both",
            "--depth=2",
            "--byte-budget=12000",
            "--scaffold-check=off",
        ];
        let first = run(&args);
        let second = run(&args);
        assert_eq!(first, second, "context changed for {focus}");
        assert_eq!(first["schema"], "robot.context");
        assert_eq!(first["schema_version"], "1.2");
        assert_eq!(first["original_query"], focus);
        assert_eq!(first["normalization"]["version"], "1.1");
        assert_eq!(first["resolution"]["resolver_version"], "1.2");
        let confidence = first["resolution"]["confidence"].as_str().unwrap();
        assert!(matches!(confidence, "strong" | "ambiguous"));
        if confidence == "strong" {
            assert!(
                !first["matched_nodes"].as_array().unwrap().is_empty(),
                "{focus}"
            );
        } else {
            assert_eq!(first["matched_nodes"], serde_json::json!([]));
            assert_eq!(first["context_nodes"], serde_json::json!([]));
        }
        assert!(
            first["matched_nodes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|node| {
                    node["inclusion_reasons"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|reason| reason == "focus_match")
                })
        );
        assert!(
            first["matched_nodes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|node| node.get("annotation_provenance").is_some())
        );
    }
}

#[test]
fn context_ambiguity_and_weak_evidence_never_fabricate_graph_context() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let fixture = fixture.to_str().unwrap();
    let ambiguous = run(&[fixture, "--robot-context", "pkg"]);
    assert_eq!(ambiguous["resolution"]["confidence"], "ambiguous");
    assert_eq!(ambiguous["resolution"]["ambiguous"], true);
    assert_eq!(
        ambiguous["resolution"]["selected_anchor_ids"],
        serde_json::json!([])
    );
    assert_eq!(ambiguous["matched_nodes"], serde_json::json!([]));
    assert_eq!(ambiguous["context_nodes"], serde_json::json!([]));

    let exact = run(&[fixture, "--robot-context", "file:pkg/loader/ccsm.go"]);
    assert_eq!(exact["resolution"]["confidence"], "strong");
    assert_eq!(
        exact["resolution"]["selected_anchor_ids"][0],
        "file:pkg/loader/ccsm.go"
    );
    assert!(!exact["matched_nodes"].as_array().unwrap().is_empty());
}

#[test]
fn natural_task_corpus_pins_resolution_semantics_without_opaque_ids() {
    let _guard = selfhost_context_guard();
    let repository = root();
    let fixture = repository.join(".elements/elements.scaffold.jsonl");
    let corpus: Vec<serde_json::Value> = serde_json::from_slice(
        &std::fs::read(repository.join("testdata/context/natural-task-corpus.json")).unwrap(),
    )
    .unwrap();
    for case in corpus {
        let query = case["query"].as_str().unwrap();
        let response = run(&[
            fixture.to_str().unwrap(),
            "--robot-context",
            query,
            "--scope=production",
            "--byte-budget=30000",
            "--scaffold-check=off",
        ]);
        assert_eq!(response["normalization"]["terms"], case["terms"], "{query}");
        assert_eq!(
            response["normalization"]["phrases"], case["phrases"],
            "{query}"
        );
        assert_eq!(
            response["resolution"]["confidence"], case["confidence"],
            "{query}"
        );
        assert_eq!(
            response["resolution"]["candidates"][0]["evidence"]["matched_fields"],
            case["top_fields"],
            "{query}"
        );
        for candidate in response["resolution"]["candidates"].as_array().unwrap() {
            assert!(candidate["kind"].is_string());
            assert!(candidate["summary"].is_string());
            assert!(candidate["layer"].is_string());
        }
        if query == "reconcile planned architecture" {
            assert_eq!(response["resolution"]["selection_mode"], "multi");
            assert_eq!(
                response["resolution"]["selected_anchor_ids"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
            assert_eq!(
                response["resolution"]["decision_evidence"]["multi_anchor_union_coverage_basis_points"],
                10_000
            );
        }
        if let Some(expected_path) = case["selected_path"].as_str() {
            let selected = response["resolution"]["selected_anchor_ids"][0]
                .as_str()
                .unwrap();
            let selected_path = response["resolution"]["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .find(|candidate| candidate["id"] == selected)
                .unwrap()["path"]
                .as_str()
                .unwrap();
            assert_eq!(selected_path, expected_path, "{query}");
        } else {
            assert_eq!(
                response["resolution"]["selected_anchor_ids"],
                serde_json::json!([]),
                "{query}"
            );
        }
    }
}

#[test]
#[allow(clippy::too_many_lines)] // one loop computes all coupled corpus quality metrics
fn resolver_evaluation_corpus_meets_precision_safety_and_resource_gates() {
    let _guard = selfhost_context_guard();
    let repository = root();
    let fixture = repository.join(".elements/elements.scaffold.jsonl");
    let evaluation: serde_json::Value = serde_json::from_slice(
        &std::fs::read(repository.join("testdata/context/resolver-evaluation.json")).unwrap(),
    )
    .unwrap();
    let thresholds = &evaluation["thresholds"];
    let mut evaluated = 0_u64;
    let mut top_k_relevant = 0_u64;
    let mut strong = 0_u64;
    let mut safe_strong = 0_u64;
    let mut false_strong = 0_u64;
    let mut ambiguous = 0_u64;
    let mut diverse_ambiguous = 0_u64;

    for case in evaluation["cases"].as_array().unwrap() {
        let query = case["query"].as_str().unwrap();
        let mut args = vec![
            fixture.to_str().unwrap(),
            "--robot-context",
            query,
            "--scope=production",
            "--byte-budget=30000",
            "--scaffold-check=off",
        ];
        let language_arg;
        if let Some(language) = case["language"].as_str() {
            language_arg = format!("--language={language}");
            args.push(&language_arg);
        }
        let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
            .args(&args)
            .output()
            .unwrap();
        if let Some(expected_status) = case["error_match_status"].as_str() {
            assert!(!output.status.success(), "{query}");
            assert!(output.stdout.is_empty(), "{query}");
            let error: serde_json::Value =
                serde_json::from_slice(&output.stderr).unwrap_or_else(|error| {
                    panic!(
                        "{query}: parse structured error: {error}; status={}; stderr={:?}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr)
                    )
                });
            assert_eq!(
                error["error"]["details"]["match_status"], expected_status,
                "{query}"
            );
            continue;
        }
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stdout.len()
                <= usize::try_from(thresholds["maximum_serialized_bytes"].as_u64().unwrap())
                    .unwrap(),
            "{query}"
        );
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            response["resolution"]["confidence"], case["confidence"],
            "{query}"
        );
        if let Some(mode) = case["selection_mode"].as_str() {
            assert_eq!(response["resolution"]["selection_mode"], mode, "{query}");
        }
        let candidates = response["resolution"]["candidates"].as_array().unwrap();
        assert!(
            candidates.len()
                <= usize::try_from(thresholds["maximum_candidates"].as_u64().unwrap()).unwrap()
        );
        let relevant = case["relevant"].as_array().unwrap();
        let is_relevant = |candidate: &serde_json::Value| {
            relevant.iter().any(|expected| {
                candidate["path"] == expected["path"] && candidate["kind"] == expected["kind"]
            })
        };
        evaluated += 1;
        top_k_relevant += u64::from(candidates.iter().any(is_relevant));
        let confidence = response["resolution"]["confidence"].as_str().unwrap();
        if confidence == "strong" {
            strong += 1;
            let selected = response["resolution"]["selected_anchor_ids"]
                .as_array()
                .unwrap();
            let all_safe = selected.iter().all(|id| {
                candidates
                    .iter()
                    .find(|candidate| candidate["id"] == *id)
                    .is_some_and(&is_relevant)
            });
            safe_strong += u64::from(all_safe);
            false_strong += u64::from(!all_safe);
        } else if confidence == "ambiguous" {
            ambiguous += 1;
            let signatures = candidates
                .iter()
                .map(|candidate| {
                    (
                        candidate["kind"].as_str().unwrap(),
                        candidate["path"]
                            .as_str()
                            .unwrap()
                            .split('/')
                            .next()
                            .unwrap(),
                    )
                })
                .collect::<std::collections::BTreeSet<_>>();
            diverse_ambiguous += u64::from(signatures.len() >= 2);
        }
        let memory_proxy = candidates.len()
            + response["matched_nodes"].as_array().unwrap().len()
            + response["context_nodes"].as_array().unwrap().len()
            + response["boundaries"].as_array().unwrap().len();
        assert!(
            memory_proxy
                <= usize::try_from(thresholds["maximum_node_memory_proxy"].as_u64().unwrap(),)
                    .unwrap(),
            "{query}"
        );
    }

    let basis_points = |numerator: u64, denominator: u64| numerator * 10_000 / denominator.max(1);
    assert!(
        basis_points(top_k_relevant, evaluated)
            >= thresholds["top_k_precision_basis_points"].as_u64().unwrap()
    );
    assert!(
        basis_points(safe_strong, strong)
            >= thresholds["safe_winner_precision_basis_points"]
                .as_u64()
                .unwrap()
    );
    assert!(
        basis_points(false_strong, evaluated)
            <= thresholds["maximum_false_strong_basis_points"]
                .as_u64()
                .unwrap()
    );
    assert!(
        basis_points(diverse_ambiguous, ambiguous)
            >= thresholds["minimum_ambiguous_diverse_basis_points"]
                .as_u64()
                .unwrap()
    );
}

#[test]
#[ignore = "performance gate runs explicitly against the release binary"]
fn resolver_evaluation_corpus_performance_gate() {
    let _guard = selfhost_context_guard();
    let repository = root();
    let fixture = repository.join(".elements/elements.scaffold.jsonl");
    let evaluation: serde_json::Value = serde_json::from_slice(
        &std::fs::read(repository.join("testdata/context/resolver-evaluation.json")).unwrap(),
    )
    .unwrap();
    let started = Instant::now();

    for case in evaluation["cases"].as_array().unwrap() {
        let query = case["query"].as_str().unwrap();
        let mut args = vec![
            fixture.to_str().unwrap(),
            "--robot-context",
            query,
            "--scope=production",
            "--byte-budget=30000",
            "--scaffold-check=off",
        ];
        let language_arg;
        if let Some(language) = case["language"].as_str() {
            language_arg = format!("--language={language}");
            args.push(&language_arg);
        }
        let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            case["error_match_status"].as_str().is_none(),
            "{query}: status={}; stderr={:?}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let elapsed = started.elapsed();
    let maximum = evaluation["thresholds"]["maximum_elapsed_millis"]
        .as_u64()
        .unwrap();
    assert!(
        elapsed.as_millis() <= u128::from(maximum),
        "resolver evaluation took {elapsed:?}, exceeding {maximum}ms"
    );
}

#[test]
fn context_resolution_budget_only_bounds_unselected_responses() {
    let _guard = selfhost_context_guard();
    let fixture = root().join(".elements/elements.scaffold.jsonl");
    let fixture = fixture.to_str().unwrap();
    let ambiguous = run(&[
        fixture,
        "--robot-context",
        "emit robot json output",
        "--scope=production",
        "--byte-budget=12000",
        "--scaffold-check=off",
        "--resolution-byte-budget=8000",
    ]);
    assert!(
        ambiguous["resolution"]["selected_anchor_ids"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(ambiguous["budget"]["byte_budget"], 8000);

    let strong = run(&[
        fixture,
        "--robot-context",
        "crates/elements-app/src/robot_context.rs",
        "--scope=production",
        "--byte-budget=12000",
        "--scaffold-check=off",
        "--resolution-byte-budget=1",
    ]);
    assert_eq!(strong["resolution"]["selection_mode"], "single");
    assert_eq!(strong["budget"]["byte_budget"], 12000);
}

#[test]
fn selfhost_context_scale_is_bounded_fast_and_byte_stable() {
    let _guard = selfhost_context_guard();
    let fixture = root().join(".elements/elements.scaffold.jsonl");
    let args = [
        fixture.to_str().unwrap(),
        "--robot-context",
        "serve viewer session transport",
        "--scope=production",
        "--byte-budget=12000",
        "--scaffold-check=off",
    ];
    let first = run(&args);
    for _ in 0..10 {
        assert_eq!(run(&args), first);
    }
    assert!(first["resolution"]["candidates"].as_array().unwrap().len() <= 3);
    assert!(first["matched_nodes"].as_array().unwrap().len() <= 1);
    assert!(serde_json::to_vec_pretty(&first).unwrap().len() < 12_000);

    let absent = run(&[
        fixture.to_str().unwrap(),
        "--robot-context",
        "quuxblorb",
        "--scaffold-check=off",
    ]);
    assert_eq!(absent["resolution"]["confidence"], "weak");
    assert!(
        absent["resolution"]["candidates"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
#[ignore = "performance gate runs explicitly against the release binary"]
fn selfhost_context_scale_performance_gate() {
    let _guard = selfhost_context_guard();
    let fixture = root().join(".elements/elements.scaffold.jsonl");
    let args = [
        fixture.to_str().unwrap(),
        "--robot-context",
        "serve viewer session transport",
        "--scope=production",
        "--byte-budget=12000",
        "--scaffold-check=off",
    ];
    let started = Instant::now();
    for _ in 0..11 {
        let _ = run(&args);
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed.as_secs_f64() < 10.0,
        "self-host context scale workload took {elapsed:?}"
    );
}

#[test]
fn minimal_summary_matches_contract_totals_and_induced_filter() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let all = run(&[fixture.to_str().unwrap(), "--robot-summary"]);
    assert_eq!(all["total_nodes"], 4);
    assert_eq!(all["total_edges"], 1);
    assert_eq!(all["components"], 3);
    assert_eq!(all["languages"]["go"], 4);
    let packages = run(&[
        fixture.to_str().unwrap(),
        "--robot-summary",
        "--kinds=package",
    ]);
    assert_eq!(packages["total_nodes"], 2);
    assert_eq!(packages["total_edges"], 0);
}

#[test]
fn semantic_filters_apply_to_summary_search_and_node_neighborhoods() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let fixture = fixture.to_str().unwrap();
    let summary = run(&[
        fixture,
        "--robot-summary",
        "--language=go",
        "--path-prefix=pkg/loader",
    ]);
    assert_eq!(summary["total_nodes"], 2);
    assert_eq!(summary["total_edges"], 0);

    let search = run(&[fixture, "--robot-search", "ccsm", "--package=pkg/loader"]);
    assert_eq!(search["total_matches"], 1);
    assert_eq!(search["results"][0]["path"], "pkg/loader/ccsm.go");

    let node = run(&[
        fixture,
        "--robot-node",
        "pkg/loader/ccsm.go",
        "--path-prefix=pkg/loader",
    ]);
    assert_eq!(node["total_dependencies"], 0);
    assert_eq!(node["dependencies"], serde_json::json!([]));
}

#[test]
fn context_reports_conjunctive_filter_exclusion_separately_from_no_match() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let fixture = fixture.to_str().unwrap();
    let excluded = run_failure(&[
        fixture,
        "--robot-context",
        "ccsm",
        "--language=rust",
        "--path-prefix=pkg/loader",
    ]);
    assert_eq!(excluded["error"]["kind"], "not_found");
    assert_eq!(
        excluded["error"]["details"]["match_status"],
        "excluded_by_filters"
    );
    assert_eq!(
        excluded["error"]["details"]["filter_semantics"],
        "conjunctive"
    );
    let filters: serde_json::Value = serde_json::from_str(
        excluded["error"]["details"]["active_filters"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(filters["language"], "rust");
    assert_eq!(filters["path_prefix"], "pkg/loader");

    let absent = run(&[fixture, "--robot-context", "definitely-absent"]);
    assert_eq!(absent["resolution"]["confidence"], "weak");
    assert!(
        absent["resolution"]["candidates"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn minimal_node_resolves_path_and_preserves_empty_arrays() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let value = run(&[
        fixture.to_str().unwrap(),
        "--robot-node",
        "pkg/loader/ccsm.go",
    ]);
    assert_eq!(value["id"], "file:pkg/loader/ccsm.go");
    assert_eq!(value["dependencies"].as_array().unwrap().len(), 1);
    assert_eq!(value["reverse_dependencies"], serde_json::json!([]));
    assert_eq!(value["parents"][0]["related_id"], "pkg:pkg/loader");
}

#[test]
fn node_resolves_presentation_and_qualified_declaration_locators() {
    let temporary = tempfile::tempdir().unwrap();
    let fixture = temporary.path().join("declarations.jsonl");
    std::fs::write(
		&fixture,
		concat!(
			"{\"record_type\":\"element\",\"id\":\"method:first\",\"kind\":\"method\",\"name\":\"run\",\"language\":\"rust\",\"structural_level\":\"member\",\"semantic_locator\":{\"kind\":\"method\",\"language\":\"rust\",\"repo_relative_path\":\"src/lib.rs\",\"qualified_name\":\"First.run\",\"receiver_type\":\"First\"}}\n",
			"{\"record_type\":\"element\",\"id\":\"method:second\",\"kind\":\"method\",\"name\":\"run\",\"language\":\"rust\",\"structural_level\":\"member\",\"semantic_locator\":{\"kind\":\"method\",\"language\":\"rust\",\"repo_relative_path\":\"src/lib.rs\",\"qualified_name\":\"Second.run\",\"receiver_type\":\"Second\"}}\n"
		),
	)
	.unwrap();
    let fixture = fixture.to_str().unwrap();
    let qualified = run(&[fixture, "--robot-node", "symbol:src/lib.rs#First.run"]);
    assert_eq!(qualified["id"], "method:first");

    let output = Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .args([fixture, "--robot-node", "src/lib.rs#run"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("declaration locator") && stderr.contains("ambiguous"),
        "{stderr}"
    );
}

#[test]
fn search_orders_files_before_packages_and_limit_keeps_total() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let value = run(&[
        fixture.to_str().unwrap(),
        "--robot-search",
        "loader",
        "--limit=1",
    ]);
    assert_eq!(value["total_matches"], 2);
    assert_eq!(value["results"].as_array().unwrap().len(), 1);
    assert_eq!(value["results"][0]["kind"], "file");
}

#[test]
fn pinned_selfhost_production_matches_go_scope_and_package_loc_semantics() {
    let fixture = root().join("testdata/ccsm/selfhost-slice.jsonl");
    let value = run(&[
        fixture.to_str().unwrap(),
        "--robot-summary",
        "--scope=production",
    ]);
    assert_eq!(value["total_nodes"], 2);
    assert_eq!(value["node_kinds"]["package"], 2);
    assert_eq!(value["languages"]["go"], 2);
    let packages = value["packages"].as_array().unwrap();
    assert_eq!(
        packages
            .iter()
            .map(|package| package["loc"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [13_660, 1_874]
    );
    assert!(
        packages
            .iter()
            .all(|package| !package["path"].as_str().unwrap().contains("testdata"))
    );
}

#[test]
fn exact_file_path_wins_over_declarations_and_summary_computes_cycles_and_main() {
    let temporary = tempfile::tempdir().unwrap();
    let fixture = temporary.path().join("model.jsonl");
    std::fs::write(&fixture, concat!(
        "{\"record_type\":\"element\",\"id\":\"file:a.go\",\"kind\":\"file\",\"name\":\"a.go\",\"language\":\"go\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"go\",\"repo_relative_path\":\"a.go\"},\"functions\":[{\"name\":\"main\",\"arity\":0,\"is_public\":false}]}\n",
        "{\"record_type\":\"element\",\"id\":\"fn:main\",\"kind\":\"function\",\"name\":\"main\",\"language\":\"go\",\"semantic_locator\":{\"kind\":\"function\",\"language\":\"go\",\"repo_relative_path\":\"a.go\",\"qualified_name\":\"main\"}}\n",
        "{\"record_type\":\"element\",\"id\":\"file:b.go\",\"kind\":\"file\",\"name\":\"b.go\",\"language\":\"go\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"go\",\"repo_relative_path\":\"b.go\"}}\n",
        "{\"record_type\":\"dependency\",\"id\":\"a-b\",\"source\":\"file:a.go\",\"target\":\"file:b.go\",\"kind\":\"call\"}\n",
        "{\"record_type\":\"dependency\",\"id\":\"b-a\",\"source\":\"file:b.go\",\"target\":\"file:a.go\",\"kind\":\"call\"}\n"
    )).unwrap();
    let node = run(&[fixture.to_str().unwrap(), "--robot-node", "a.go"]);
    assert_eq!(node["id"], "file:a.go");
    let summary = run(&[fixture.to_str().unwrap(), "--robot-summary"]);
    assert_eq!(summary["cycle_count"], 1);
    assert_eq!(summary["entrypoints"][0]["id"], "file:a.go");
}

#[test]
fn parallel_selfhost_matches_twenty_pinned_go_projections() {
    let fixture = root().join("../elements-viewer/testdata/selfhost/elements.scaffold.jsonl");
    if !fixture.is_file() {
        return;
    } // the parallel-repository differential is additive in standalone clones
    let expected_node: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root().join("testdata/compat/go-baseline/selfhost-node.normalized"))
            .unwrap(),
    )
    .unwrap();
    let mut expected_summary: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root().join("testdata/compat/go-baseline/selfhost-summary.normalized"))
            .unwrap(),
    )
    .unwrap();
    let actual_node = run(&[
        fixture.to_str().unwrap(),
        "--robot-node",
        "pkg/loader/loader.go",
        "--limit=5",
        "--compact",
    ]);
    let actual_summary = run(&[
        fixture.to_str().unwrap(),
        "--robot-summary",
        "--scope=production",
        "--kinds=file,package",
        "--compact",
    ]);
    // Retained scaffolds without a content witness are explicitly unknown;
    // modification-time heuristics no longer manufacture a stale judgment.
    assert_eq!(actual_summary["scaffold_status"], "unknown");
    expected_summary["scaffold_status"] = serde_json::json!("unknown");
    let projections = [
        (&actual_summary, &expected_summary, "/hierarchy"),
        (&actual_summary, &expected_summary, "/total_nodes"),
        (&actual_summary, &expected_summary, "/total_edges"),
        (&actual_summary, &expected_summary, "/node_kinds"),
        (&actual_summary, &expected_summary, "/top_level_dirs"),
        (&actual_node, &expected_node, "/id"),
        (&actual_node, &expected_node, "/kind"),
        (&actual_node, &expected_node, "/path"),
        (&actual_node, &expected_node, "/display_name"),
        (&actual_node, &expected_node, "/children"),
        (&actual_node, &expected_node, "/dependencies"),
        (&actual_node, &expected_node, "/reverse_dependencies"),
        (&actual_node, &expected_node, "/parents"),
        (&actual_node, &expected_node, "/primary_parent_id"),
        (&actual_node, &expected_node, "/total_children"),
        (&actual_node, &expected_node, "/total_dependencies"),
        (&actual_node, &expected_node, "/total_reverse_dependencies"),
        (&actual_node, &expected_node, "/source_file"),
        (&actual_node, &expected_node, "/truncated"),
        (&actual_node, &expected_node, "/facts"),
    ];
    assert_eq!(projections.len(), 20);
    for (actual, expected, pointer) in projections {
        assert_eq!(
            actual.pointer(pointer),
            expected.pointer(pointer),
            "projection {pointer}"
        );
    }
    assert_eq!(
        actual_summary, expected_summary,
        "full selfhost summary baseline"
    );
    assert_eq!(actual_node, expected_node, "full selfhost node baseline");
}

#[test]
fn minimal_compact_node_matches_full_normalized_go_json() {
    let fixture = root().join("testdata/ccsm/minimal.jsonl");
    let actual = run(&[
        fixture.to_str().unwrap(),
        "--robot-node",
        "file:pkg/loader/ccsm.go",
        "--compact",
    ]);
    let expected: serde_json::Value = serde_json::from_slice(
        &std::fs::read(root().join("testdata/compat/go-baseline/minimal-node.normalized")).unwrap(),
    )
    .unwrap();
    assert_eq!(actual, expected);
}
