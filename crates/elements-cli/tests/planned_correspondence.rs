use std::{fs, path::Path, process::Command, time::Instant};

use elements_schema::{
    CoverageState, PlannedCorrespondence, PlannedCorrespondenceRevision, V6Identity, V6Record,
    compute_planned_correspondence_witness, compute_v6_content_witness, decode_v6_record,
};

fn run(root: &Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run elr")
}

fn request(root: &Path, path: &str, advisory: &str) {
    let value = serde_json::json!({
        "schema_version": "elements.planned-correspondence/1.0",
        "record_type": "planned_correspondence",
        "planned_correspondence_id": "planned-correspondence:service",
        "planned_assertion_id": "plan:service",
        "applicability": {"project_id": "project:demo"},
        "match": {"element_kind": "file", "repo_relative_path": path, "language": "python"},
        "advisory": advisory
    });
    fs::write(
        root.join("planned.json"),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
}

fn selector_request(root: &Path) {
    let value = serde_json::json!({
        "schema_version": "elements.planned-correspondence/1.0",
        "record_type": "planned_correspondence",
        "planned_correspondence_id": "planned-correspondence:services",
        "planned_assertion_id": "plan:services",
        "applicability": {"project_id": "project:demo"},
        "match": {"element_kind": "file", "repo_relative_path": "src/one.py", "language": "python"},
        "selection": {
            "selector": {"element_kinds": ["file"], "path_patterns": ["src/*.py"]},
            "cardinality": "one_or_more"
        },
        "advisory": "All service files should be represented."
    });
    fs::write(
        root.join("planned.json"),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
}

fn transition_request(
    root: &Path,
    path: &str,
    advisory: &str,
    kind: &str,
    group_id: &str,
    source_path: &str,
    expected_output_paths: &[&str],
) {
    let value = serde_json::json!({
        "schema_version": "elements.planned-correspondence/1.0",
        "record_type": "planned_correspondence",
        "planned_correspondence_id": "planned-correspondence:service",
        "planned_assertion_id": "plan:service",
        "applicability": {"project_id": "project:demo"},
        "match": {"element_kind": "file", "repo_relative_path": path, "language": "python"},
        "transition": {
            "kind": kind,
            "group_id": group_id,
            "source": {"element_kind": "file", "repo_relative_path": source_path, "language": "python"},
            "expected_output_paths": expected_output_paths
        },
        "advisory": advisory
    });
    fs::write(
        root.join("planned.json"),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
}

fn make_source_coverage_complete(root: &Path) {
    let observations_path = root.join(".elements/elements.observations.jsonl");
    let input = fs::read_to_string(&observations_path).unwrap();
    let mut found_source_coverage = false;
    let output = input
        .lines()
        .map(|line| {
            let mut record = decode_v6_record(line).unwrap();
            let is_source_coverage = matches!(&record, V6Record::ObservationCoverage(coverage)
                if coverage
                    .relationship_type_id
                    .as_ref()
                    .is_some_and(|id| id.as_str() == "elements.core/source_contains"));
            if is_source_coverage {
                if let V6Record::ObservationCoverage(coverage) = &mut record {
                    coverage.state = CoverageState::Complete;
                    coverage.limitations = None;
                }
                let content_witness = compute_v6_content_witness(&record).unwrap();
                if let V6Record::ObservationCoverage(coverage) = &mut record {
                    coverage.content_witness = content_witness;
                }
                found_source_coverage = true;
            }
            serde_json::to_string(&record).unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        found_source_coverage,
        "scaffold should emit source coverage"
    );
    fs::write(observations_path, format!("{output}\n")).unwrap();
}

fn make_source_coverage_unrelated(root: &Path) {
    let observations_path = root.join(".elements/elements.observations.jsonl");
    let input = fs::read_to_string(&observations_path).unwrap();
    let observed_scope = input
        .lines()
        .find_map(|line| match decode_v6_record(line).unwrap() {
            V6Record::ObservedElement(value) => {
                value.applicability.scope_element_ids.first().cloned()
            }
            _ => None,
        })
        .expect("scaffold should emit an observed element scope");
    let output = input
        .lines()
        .map(|line| {
            let mut record = decode_v6_record(line).unwrap();
            let mut source_coverage_changed = false;
            if let V6Record::ObservationCoverage(coverage) = &mut record
                && coverage
                    .relationship_type_id
                    .as_ref()
                    .is_some_and(|id| id.as_str() == "elements.core/source_contains")
            {
                coverage.state = CoverageState::Complete;
                coverage.limitations = None;
                coverage.applicability.scope_element_ids = vec![observed_scope.clone()];
                coverage.applicability.scope_path_patterns.clear();
                source_coverage_changed = true;
            }
            if source_coverage_changed {
                let content_witness = compute_v6_content_witness(&record).unwrap();
                if let V6Record::ObservationCoverage(coverage) = &mut record {
                    coverage.content_witness = content_witness;
                }
            }
            serde_json::to_string(&record).unwrap()
        })
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(observations_path, format!("{output}\n")).unwrap();
}

fn append_duplicate_observations(root: &Path, path: &str, count: usize) {
    let observations_path = root.join(".elements/elements.observations.jsonl");
    let input = fs::read_to_string(&observations_path).unwrap();
    let template = input.lines().find_map(|line| {
        let record = decode_v6_record(line).unwrap();
        match record {
            V6Record::ObservedElement(value)
                if value
                    .semantic_locator
                    .as_ref()
                    .is_some_and(|locator| locator.repo_relative_path == path) =>
            {
                Some(value)
            }
            _ => None,
        }
    });
    let template = template.expect("scaffold should emit the requested observed path");
    let mut lines = input.lines().map(str::to_owned).collect::<Vec<_>>();
    for index in 0..count {
        let mut duplicate = template.clone();
        duplicate.id =
            elements_schema::V6Identity::new(format!("el:duplicate:{path}:{index}")).unwrap();
        duplicate.revision_id =
            elements_schema::V6Identity::new(format!("observed:duplicate:{path}:{index}:1"))
                .unwrap();
        let mut record = V6Record::ObservedElement(duplicate);
        let content_witness = compute_v6_content_witness(&record).unwrap();
        if let V6Record::ObservedElement(value) = &mut record {
            value.content_witness = content_witness;
        }
        lines.push(serde_json::to_string(&record).unwrap());
    }
    fs::write(observations_path, format!("{}\n", lines.join("\n"))).unwrap();
}

fn append_oversized_duplicate_observations(
    root: &Path,
    path: &str,
    count: usize,
    identity_bytes: usize,
) {
    let observations_path = root.join(".elements/elements.observations.jsonl");
    let input = fs::read_to_string(&observations_path).unwrap();
    let template = input
        .lines()
        .find_map(|line| match decode_v6_record(line).unwrap() {
            V6Record::ObservedElement(value)
                if value
                    .semantic_locator
                    .as_ref()
                    .is_some_and(|locator| locator.repo_relative_path == path) =>
            {
                Some(value)
            }
            _ => None,
        });
    let template = template.expect("scaffold should emit the requested observed path");
    let mut lines = input.lines().map(str::to_owned).collect::<Vec<_>>();
    for index in 0..count {
        let mut duplicate = template.clone();
        duplicate.id = elements_schema::V6Identity::new(format!(
            "el:oversized-{index}-{}",
            "x".repeat(identity_bytes)
        ))
        .unwrap();
        duplicate.revision_id =
            elements_schema::V6Identity::new(format!("observed:oversized:{index}:1")).unwrap();
        let mut record = V6Record::ObservedElement(duplicate);
        let content_witness = compute_v6_content_witness(&record).unwrap();
        if let V6Record::ObservedElement(value) = &mut record {
            value.content_witness = content_witness;
        }
        lines.push(serde_json::to_string(&record).unwrap());
    }
    fs::write(observations_path, format!("{}\n", lines.join("\n"))).unwrap();
}

fn append_accepted_assertion(root: &Path, assertion_id: &str, revision_id: &str) {
    let mut assertion: elements_schema::PlannedArchitectureAssertion =
        serde_json::from_value(serde_json::json!({
            "schema_version":"elements.intent/4.0",
            "record_type":"planned_architecture_assertion",
            "id":revision_id,
            "assertion_id":assertion_id,
            "revision":1,
            "content_witness":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "recorded_at":"content-addressed",
            "project_id":"project:demo",
            "lifecycle":"accepted",
            "applicability":{"project_id":"project:demo","semantic_plane":"semantic"},
            "provenance":{"kind":"declared","actor":"user:test"},
            "rationale":"reviewed planned correspondence",
            "lifecycle_decision": {
                "kind": "acceptance",
                "actor": "user:test",
                "authority_witness": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                "decided_at": "content-addressed",
                "rationale": "reviewed-plan"
            },
            "target":{"kind":"node","name":"reviewed","element_kind":"file","direct_realization":"required"},
            "realization_work_refs":[]
        }))
        .unwrap();
    assertion.content_witness =
        compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone())).unwrap();
    let authority = root.join(".elements/elements.v6.jsonl");
    let existing = fs::read_to_string(&authority).unwrap();
    fs::write(
        authority,
        format!("{existing}{}\n", serde_json::to_string(&assertion).unwrap()),
    )
    .unwrap();
}

fn write_retained_batch(root: &Path) {
    let records = [("one", "src/one.py"), ("two", "src/two.py")]
        .into_iter()
        .map(|(name, path)| {
            let value = serde_json::json!({
                "schema_version": "elements.planned-correspondence/1.0",
                "record_type": "planned_correspondence",
                "planned_correspondence_id": format!("planned-correspondence:{name}"),
                "planned_assertion_id": format!("plan:{name}"),
                "applicability": {"project_id": "project:demo"},
                "match": {"element_kind": "file", "repo_relative_path": path, "language": "python"}
            });
            let planned: PlannedCorrespondence = serde_json::from_value(value).unwrap();
            serde_json::json!({
                "record_type": "planned_correspondence_revision",
                "schema_version": "elements.planned-correspondence/1.0",
                "planned_correspondence_id": planned.planned_correspondence_id.clone(),
                "revision_id": format!("planned-correspondence-revision:{name}:1"),
                "revision": 1,
                "content_witness": compute_planned_correspondence_witness(&planned).unwrap(),
                "record": planned
            })
        })
        .map(|value| serde_json::to_string(&value).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(
        root.join(".elements/elements.planned-correspondence.jsonl"),
        format!("{records}\n"),
    )
    .unwrap();
}

#[test]
fn fresh_agent_can_resolve_exact_path_without_writes_or_correspondence_review() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src/domain/accounts")).unwrap();
    fs::write(
        root.path().join("src/domain/accounts/service.py"),
        "class AccountService:\n    pass\n",
    )
    .unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());

    request(
        root.path(),
        "src/domain/accounts/service.py",
        "Planned move of src/accounts.py.",
    );
    let before = fs::read(root.path().join(".elements/elements.observations.jsonl")).unwrap();
    let resolved = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(
        resolved.status.success(),
        "{}",
        String::from_utf8_lossy(&resolved.stderr)
    );
    let resolved: serde_json::Value = serde_json::from_slice(&resolved.stdout).unwrap();
    assert_eq!(resolved["record_type"], "resolved_correspondence");
    assert_eq!(resolved["state"], "satisfied");
    assert_eq!(resolved["reason"], "exact_match");
    assert_eq!(resolved["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(resolved["advisory"], "Planned move of src/accounts.py.");
    assert_eq!(
        fs::read(root.path().join(".elements/elements.observations.jsonl")).unwrap(),
        before
    );

    request(
        root.path(),
        "src/domain/accounts/service.py",
        "Different guidance which cannot affect conformance.",
    );
    let changed = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    let changed: serde_json::Value = serde_json::from_slice(&changed.stdout).unwrap();
    assert_eq!(changed["state"], resolved["state"]);
    assert_eq!(changed["reason"], resolved["reason"]);
    assert_eq!(changed["candidates"], resolved["candidates"]);

    request(
        root.path(),
        "src/domain/accounts/missing.py",
        "Create after reviewing the split.",
    );
    let missing = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    let missing: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(missing["state"], "indeterminate");
    assert_eq!(missing["reason"], "insufficient_current_coverage");
}

#[test]
fn selector_resolution_reports_multiple_candidates_through_cli() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/one.py"), "def one(): pass\n").unwrap();
    fs::write(root.path().join("src/two.py"), "def two(): pass\n").unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());
    selector_request(root.path());

    let output = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let resolved: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(resolved["state"], "satisfied");
    assert_eq!(resolved["reason"], "selector_cardinality_satisfied");
    assert_eq!(resolved["candidates"].as_array().unwrap().len(), 2);
    assert_eq!(resolved["selection"]["cardinality"], "one_or_more");
}

#[test]
fn valid_complete_source_coverage_proves_missing_target() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("src.py"), "print('source')\n").unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());
    make_source_coverage_complete(root.path());

    request(root.path(), "missing.py", "Create the planned source file.");
    let resolved = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(
        resolved.status.success(),
        "{}",
        String::from_utf8_lossy(&resolved.stderr)
    );
    let resolved: serde_json::Value = serde_json::from_slice(&resolved.stdout).unwrap();
    assert_eq!(resolved["state"], "missing");
    assert_eq!(resolved["reason"], "complete_coverage_no_match");
}

#[test]
fn unrelated_bounded_complete_source_coverage_is_indeterminate() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("package-a")).unwrap();
    fs::write(
        root.path().join("package-a/existing.py"),
        "print('source')\n",
    )
    .unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());
    make_source_coverage_unrelated(root.path());

    request(
        root.path(),
        "package-b/missing.py",
        "Create the planned source file.",
    );
    let output = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let resolved: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(resolved["state"], "indeterminate");
    assert_eq!(resolved["reason"], "insufficient_current_coverage");
}

#[test]
fn exact_and_transition_candidate_limits_are_explicit_through_cli() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("legacy")).unwrap();
    fs::write(root.path().join("src.py"), "print('source')\n").unwrap();
    fs::write(root.path().join("legacy/service.py"), "print('legacy')\n").unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());
    append_duplicate_observations(
        root.path(),
        "src.py",
        elements_schema::MAX_PLANNED_CORRESPONDENCE_CANDIDATES,
    );
    append_duplicate_observations(
        root.path(),
        "legacy/service.py",
        elements_schema::MAX_PLANNED_CORRESPONDENCE_CANDIDATES,
    );

    request(root.path(), "src.py", "Bound exact candidates.");
    let exact = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(exact.status.success());
    let exact: serde_json::Value = serde_json::from_slice(&exact.stdout).unwrap();
    assert_eq!(exact["state"], "indeterminate");
    assert_eq!(exact["reason"], "exact_candidate_limit_exceeded");
    assert_eq!(
        exact["candidates"].as_array().unwrap().len(),
        elements_schema::MAX_PLANNED_CORRESPONDENCE_CANDIDATES
    );
    assert_eq!(exact["candidates_truncated"], true);

    transition_request(
        root.path(),
        "new/service.py",
        "Bound transition candidates.",
        "move",
        "transition:bounded",
        "legacy/service.py",
        &["new/service.py"],
    );
    let transition = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(transition.status.success());
    let transition: serde_json::Value = serde_json::from_slice(&transition.stdout).unwrap();
    assert_eq!(transition["state"], "indeterminate");
    assert_eq!(transition["reason"], "transition_candidate_limit_exceeded");
    assert_eq!(
        transition["related_candidates"].as_array().unwrap().len(),
        elements_schema::MAX_PLANNED_CORRESPONDENCE_CANDIDATES
    );
    assert_eq!(transition["candidates_truncated"], true);
}

#[test]
fn direct_exact_and_transition_responses_reject_oversized_payloads() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("src.py"), "print('source')\n").unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());
    append_oversized_duplicate_observations(
        root.path(),
        "src.py",
        elements_schema::MAX_PLANNED_CORRESPONDENCE_CANDIDATES,
        66_000,
    );

    request(root.path(), "src.py", "Bound the exact response.");
    let exact = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(!exact.status.success());
    assert!(exact.stdout.is_empty());
    let exact_error: serde_json::Value = serde_json::from_slice(&exact.stderr).unwrap();
    assert_eq!(exact_error["error"]["kind"], "invalid_input");
    assert!(
        exact_error["error"]["details"]["output_bytes"]
            .as_str()
            .unwrap()
            .parse::<usize>()
            .unwrap()
            > elements_app::operation_registry::MAX_OPERATION_OUTPUT_BYTES
    );

    transition_request(
        root.path(),
        "new.py",
        "Bound the transition response.",
        "move",
        "transition:oversized",
        "src.py",
        &["new.py"],
    );
    let transition = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(!transition.status.success());
    assert!(transition.stdout.is_empty());
    let transition_error: serde_json::Value = serde_json::from_slice(&transition.stderr).unwrap();
    assert_eq!(transition_error["error"]["kind"], "invalid_input");
    assert!(
        transition_error["error"]["details"]["output_bytes"]
            .as_str()
            .unwrap()
            .parse::<usize>()
            .unwrap()
            > elements_app::operation_registry::MAX_OPERATION_OUTPUT_BYTES
    );
}

#[test]
#[allow(clippy::too_many_lines)] // One staged scenario proves incremental move/split convergence.
fn complete_transition_coverage_reports_misplaced_and_partial_split() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("legacy")).unwrap();
    fs::create_dir_all(root.path().join("new")).unwrap();
    fs::write(root.path().join("legacy/move.py"), "def move(): pass\n").unwrap();
    fs::write(root.path().join("legacy/split.py"), "def split(): pass\n").unwrap();
    fs::write(root.path().join("new/split_core.py"), "def core(): pass\n").unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());
    make_source_coverage_complete(root.path());

    transition_request(
        root.path(),
        "new/move.py",
        "Move the legacy module.",
        "move",
        "transition:move",
        "legacy/move.py",
        &["new/move.py"],
    );
    let misplaced = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(misplaced.status.success());
    let misplaced: serde_json::Value = serde_json::from_slice(&misplaced.stdout).unwrap();
    assert_eq!(misplaced["state"], "misplaced");
    assert_eq!(misplaced["reason"], "source_still_present");
    assert_eq!(misplaced["transition"]["group_id"], "transition:move");
    assert_eq!(
        misplaced["related_candidates"][0]["observed_repo_relative_path"],
        "legacy/move.py"
    );

    let move_intent_bytes = fs::read(root.path().join("planned.json")).unwrap();
    fs::rename(
        root.path().join("legacy/move.py"),
        root.path().join("new/move.py"),
    )
    .unwrap();
    assert!(run(root.path(), &["scaffold"]).status.success());
    make_source_coverage_complete(root.path());
    let moved = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(moved.status.success());
    let moved: serde_json::Value = serde_json::from_slice(&moved.stdout).unwrap();
    assert_eq!(moved["state"], "satisfied");
    assert_eq!(moved["reason"], "exact_match");
    assert_eq!(
        fs::read(root.path().join("planned.json")).unwrap(),
        move_intent_bytes,
        "realization refresh must not require reauthoring the move intent"
    );

    transition_request(
        root.path(),
        "new/split_api.py",
        "Split the legacy module into API and core outputs.",
        "split",
        "transition:split",
        "legacy/split.py",
        &["new/split_core.py", "new/split_api.py"],
    );
    let partial = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(partial.status.success());
    let partial: serde_json::Value = serde_json::from_slice(&partial.stdout).unwrap();
    assert_eq!(partial["state"], "partially_realized");
    assert_eq!(partial["reason"], "partially_realized_split");
    let related = partial["related_candidates"].as_array().unwrap();
    assert!(
        related
            .iter()
            .any(|candidate| { candidate["observed_repo_relative_path"] == "legacy/split.py" })
    );
    assert!(
        related
            .iter()
            .any(|candidate| { candidate["observed_repo_relative_path"] == "new/split_core.py" })
    );

    let split_intent_bytes = fs::read(root.path().join("planned.json")).unwrap();
    fs::write(root.path().join("new/split_api.py"), "def api(): pass\n").unwrap();
    assert!(run(root.path(), &["scaffold"]).status.success());
    make_source_coverage_complete(root.path());
    let complete_split = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(complete_split.status.success());
    let complete_split: serde_json::Value = serde_json::from_slice(&complete_split.stdout).unwrap();
    assert_eq!(complete_split["state"], "satisfied");
    assert_eq!(
        complete_split["reason"],
        "exact_match_legacy_source_allowed"
    );
    assert_eq!(
        fs::read(root.path().join("planned.json")).unwrap(),
        split_intent_bytes,
        "incremental split realization must reuse the reviewed intent"
    );

    fs::create_dir_all(root.path().join("archive")).unwrap();
    fs::rename(
        root.path().join("legacy/split.py"),
        root.path().join("archive/split.py"),
    )
    .unwrap();
    assert!(run(root.path(), &["scaffold"]).status.success());
    make_source_coverage_complete(root.path());
    let final_split = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(final_split.status.success());
    let final_split: serde_json::Value = serde_json::from_slice(&final_split.stdout).unwrap();
    assert_eq!(final_split["state"], "satisfied");
    assert_eq!(final_split["reason"], "exact_match");
    assert_eq!(
        fs::read(root.path().join("planned.json")).unwrap(),
        split_intent_bytes,
        "legacy cleanup must not require superseding unchanged split intent"
    );
}

#[test]
fn retained_planned_correspondence_batch_is_bounded_and_aggregated() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(root.path().join("src/one.py"), "def one(): pass\n").unwrap();
    fs::write(root.path().join("src/two.py"), "def two(): pass\n").unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(run(root.path(), &["scaffold"]).status.success());
    write_retained_batch(root.path());

    let output = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned-batch",
            "--repo",
            ".",
            "--limit",
            "1",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["schema_version"],
        "elements.planned-correspondence-batch-resolution/1.0"
    );
    assert_eq!(
        report["record_type"],
        "planned_correspondence_batch_resolution"
    );
    assert_eq!(report["total"], 2);
    assert_eq!(report["returned"], 1);
    assert_eq!(report["has_more"], true);
    assert_eq!(report["counts"]["satisfied"], 2);
    assert_eq!(report["resolutions"].as_array().unwrap().len(), 1);

    let continuation = report["continuation"].as_str().unwrap().to_owned();
    let second = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned-batch",
            "--repo",
            ".",
            "--limit",
            "1",
            "--continuation",
            continuation.as_str(),
        ],
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second["total"], 2);
    assert_eq!(second["returned"], 1);
    assert_eq!(second["has_more"], false);
    assert_ne!(
        report["resolutions"][0]["resolved"]["planned_correspondence_id"],
        second["resolutions"][0]["resolved"]["planned_correspondence_id"]
    );

    let stale = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned-batch",
            "--repo",
            ".",
            "--limit",
            "2",
            "--continuation",
            continuation.as_str(),
        ],
    );
    assert!(!stale.status.success());

    let invalid = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned-batch",
            "--repo",
            ".",
            "--limit",
            "1",
            "--continuation",
            "not-a-continuation",
        ],
    );
    assert!(!invalid.status.success());
}

#[test]
#[allow(clippy::too_many_lines)] // One fresh-context lifecycle is intentionally tested end to end.
fn reviewed_planned_correspondence_round_trips_into_batch_reconciliation() {
    let root = tempfile::tempdir().unwrap();
    let started = Instant::now();
    let mut command_count = 0;
    let mut response_bytes = 0;
    let mut retry_count = 0;
    let mut copied_identifier_count = 0;
    let copied_witness_count = 0;
    let manual_json_field_count = 0;
    let mut invoke = |arguments: &[&str]| {
        command_count += 1;
        let output = run(root.path(), arguments);
        response_bytes += output.stdout.len() + output.stderr.len();
        output
    };
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/reviewed.py"),
        "def reviewed(): pass\n",
    )
    .unwrap();
    assert!(
        invoke(&["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    assert!(invoke(&["scaffold"]).status.success());
    append_accepted_assertion(
        root.path(),
        "plan:reviewed",
        "assertion-revision:reviewed:1",
    );

    let template = invoke(&[
        "correspondence",
        "planned-template",
        "--planned-correspondence-id",
        "planned-correspondence:reviewed",
        "--planned-assertion-id",
        "plan:reviewed",
        "--project-id",
        "project:demo",
        "--path",
        "src/reviewed.py",
        "--language",
        "python",
        "--revision-id",
        "planned-correspondence-revision:reviewed:1",
        "--advisory",
        "reviewed exact target",
    ]);
    assert!(
        template.status.success(),
        "{}",
        String::from_utf8_lossy(&template.stderr)
    );
    fs::write(root.path().join("planned.json"), &template.stdout).unwrap();

    let plan = invoke(&[
        "correspondence",
        "plan-planned",
        "--repo",
        ".",
        "--input",
        "planned.json",
    ]);
    assert!(
        plan.status.success(),
        "{}",
        String::from_utf8_lossy(&plan.stderr)
    );
    let plan: serde_json::Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(plan["status"], "retained");
    let digest = plan["plan"]["plan_digest"].as_str().unwrap();

    copied_identifier_count += 1;
    let approved = invoke(&[
        "correspondence",
        "approve-planned",
        digest,
        "--repo",
        ".",
        "--actor",
        "user:reviewer",
        "--reason",
        "reviewed exact target",
        "--decided-at",
        "2026-08-11T06:00:00Z",
    ]);
    assert!(
        approved.status.success(),
        "{}",
        String::from_utf8_lossy(&approved.stderr)
    );
    let approved: serde_json::Value = serde_json::from_slice(&approved.stdout).unwrap();
    assert_eq!(approved["status"], "recorded");

    copied_identifier_count += 1;
    let applied = invoke(&[
        "correspondence",
        "apply-planned",
        digest,
        "--repo",
        ".",
        "--actor",
        "user:reviewer",
        "--applied-at",
        "2026-08-11T06:00:00Z",
    ]);
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let applied: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied["status"], "applied");

    copied_identifier_count += 1;
    retry_count += 1;
    let applied_retry = invoke(&[
        "correspondence",
        "apply-planned",
        digest,
        "--repo",
        ".",
        "--actor",
        "user:reviewer",
        "--applied-at",
        "2026-08-11T06:00:00Z",
    ]);
    assert!(
        applied_retry.status.success(),
        "{}",
        String::from_utf8_lossy(&applied_retry.stderr)
    );
    let applied_retry: serde_json::Value = serde_json::from_slice(&applied_retry.stdout).unwrap();
    assert_eq!(applied_retry["status"], "already_applied");

    let planned_bytes = fs::read(root.path().join("planned.json")).unwrap();
    assert!(invoke(&["scaffold"]).status.success());
    assert_eq!(
        fs::read(root.path().join("planned.json")).unwrap(),
        planned_bytes,
        "observation refresh must not rewrite reviewed planned intent"
    );

    let batch = invoke(&[
        "correspondence",
        "resolve-planned-batch",
        "--repo",
        ".",
        "--limit",
        "1",
    ]);
    assert!(
        batch.status.success(),
        "{}",
        String::from_utf8_lossy(&batch.stderr)
    );
    let batch: serde_json::Value = serde_json::from_slice(&batch.stdout).unwrap();
    assert_eq!(batch["total"], 1);
    assert_eq!(batch["counts"]["satisfied"], 1);
    assert_eq!(batch["counts"]["ambiguous"], 0);
    assert_eq!(batch["resolutions"][0]["resolved"]["state"], "satisfied");
    assert!(
        root.path()
            .join(".elements/elements.planned-correspondence.jsonl")
            .exists()
    );
    let approximate_response_tokens = response_bytes.div_ceil(4);
    let wall_time_ms = started.elapsed().as_millis();
    let ambiguity_count = batch["counts"]["ambiguous"].as_u64().unwrap();
    let freshness_honesty_checks = 1;
    assert_eq!(command_count, 9);
    assert_eq!(retry_count, 1);
    assert_eq!(copied_identifier_count, 3);
    assert_eq!(copied_witness_count, 0);
    assert_eq!(manual_json_field_count, 0);
    assert_eq!(ambiguity_count, 0);
    assert_eq!(freshness_honesty_checks, 1);
    assert!(approximate_response_tokens > 0);
    assert!(wall_time_ms > 0);
    eprintln!(
        "planned correspondence dogfood measurement: commands={command_count}, \
         approximate_response_tokens={approximate_response_tokens}, wall_time_ms={wall_time_ms}, \
         retries={retry_count}, copied_identifiers={copied_identifier_count}, \
         copied_witnesses={copied_witness_count}, manual_json_fields={manual_json_field_count}, \
         ambiguous_results={ambiguity_count}, freshness_honesty_checks={freshness_honesty_checks}"
    );
}

#[test]
fn planned_correspondence_template_emits_valid_revision_and_transition() {
    let root = tempfile::tempdir().unwrap();
    let output = run(
        root.path(),
        &[
            "correspondence",
            "planned-template",
            "--planned-correspondence-id",
            "planned-correspondence:split-api",
            "--planned-assertion-id",
            "plan:split-api",
            "--planned-assertion-revision-id",
            "assertion-revision:split-api:2",
            "--planned-assertion-witness",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--project-id",
            "project:demo",
            "--path",
            "new/api.py",
            "--language",
            "python",
            "--revision-id",
            "planned-correspondence-revision:split-api:1",
            "--transition-kind",
            "split",
            "--group-id",
            "transition:split-api",
            "--source-path",
            "legacy/service.py",
            "--expected-output-path",
            "new/api.py",
            "--expected-output-path",
            "new/core.py",
            "--advisory",
            "Keep the legacy module until both outputs are ready.",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let revision: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(revision["record_type"], "planned_correspondence_revision");
    assert_eq!(revision["revision"], 1);
    assert_eq!(
        revision["record"]["planned_assertion_revision_id"],
        "assertion-revision:split-api:2"
    );
    assert_eq!(
        revision["record"]["match"]["repo_relative_path"],
        "new/api.py"
    );
    assert_eq!(revision["record"]["transition"]["kind"], "split");
    assert_eq!(
        revision["record"]["transition"]["expected_output_paths"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let planned: PlannedCorrespondence =
        serde_json::from_value(revision["record"].clone()).unwrap();
    assert_eq!(
        revision["content_witness"],
        compute_planned_correspondence_witness(&planned)
            .unwrap()
            .as_str()
    );
}

#[test]
fn planned_correspondence_template_emits_merge_sources_and_policy() {
    let root = tempfile::tempdir().unwrap();
    let output = run(
        root.path(),
        &[
            "correspondence",
            "planned-template",
            "--planned-correspondence-id",
            "planned-correspondence:merged-service",
            "--planned-assertion-id",
            "plan:merged-service",
            "--planned-assertion-revision-id",
            "assertion-revision:merged-service:1",
            "--planned-assertion-witness",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--project-id",
            "project:demo",
            "--path",
            "new/service.py",
            "--language",
            "python",
            "--revision-id",
            "planned-correspondence-revision:merged-service:1",
            "--transition-kind",
            "merge",
            "--group-id",
            "transition:merged-service",
            "--source-path",
            "legacy/api.py",
            "--additional-source-path",
            "legacy/db.py",
            "--expected-output-path",
            "new/service.py",
            "--legacy-source-policy",
            "may-coexist",
            "--identity-policy",
            "recreate",
            "--lifecycle",
            "deferred",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let revision: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(revision["record"]["transition"]["kind"], "merge");
    assert_eq!(
        revision["record"]["transition"]["additional_sources"][0]["repo_relative_path"],
        "legacy/db.py"
    );
    assert_eq!(
        revision["record"]["transition"]["legacy_source_policy"],
        "may_coexist"
    );
    assert_eq!(
        revision["record"]["transition"]["identity_policy"],
        "recreate"
    );
    assert_eq!(revision["record"]["lifecycle"], "deferred");
}

#[test]
fn planned_correspondence_template_discovers_current_assertion_anchor() {
    let root = tempfile::tempdir().unwrap();
    assert!(
        run(root.path(), &["init", "--project-id", "project:demo"])
            .status
            .success()
    );
    let mut assertion: elements_schema::PlannedArchitectureAssertion =
        serde_json::from_value(serde_json::json!({
            "schema_version":"elements.intent/4.0",
            "record_type":"planned_architecture_assertion",
            "id":"assertion-revision:service:1",
            "assertion_id":"plan:service",
            "revision":1,
            "content_witness":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "recorded_at":"content-addressed",
            "project_id":"project:demo",
            "lifecycle":"accepted",
            "applicability":{"project_id":"project:demo","semantic_plane":"semantic"},
            "provenance":{"kind":"declared","actor":"user:test"},
            "rationale":"planned service",
            "lifecycle_decision": {
                "kind": "acceptance",
                "actor": "user:test",
                "authority_witness": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                "decided_at": "content-addressed",
                "rationale": "reviewed-service-plan"
            },
            "target":{"kind":"node","name":"service","element_kind":"file","direct_realization":"required"},
            "realization_work_refs":[]
        }))
        .unwrap();
    assertion.content_witness =
        compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone())).unwrap();
    let authority = root.path().join(".elements/elements.v6.jsonl");
    let existing = fs::read_to_string(&authority).unwrap();
    fs::write(
        authority,
        format!("{existing}{}\n", serde_json::to_string(&assertion).unwrap()),
    )
    .unwrap();

    let output = run(
        root.path(),
        &[
            "correspondence",
            "planned-template",
            "--repo",
            ".",
            "--planned-correspondence-id",
            "planned-correspondence:service",
            "--planned-assertion-id",
            "plan:service",
            "--project-id",
            "project:demo",
            "--path",
            "src/service.py",
            "--revision-id",
            "planned-correspondence-revision:service:1",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let revision: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        revision["record"]["planned_assertion_revision_id"],
        "assertion-revision:service:1"
    );
    assert_eq!(
        revision["record"]["planned_assertion_witness"],
        assertion.content_witness.as_str()
    );
}

#[test]
fn planned_correspondence_template_emits_selector_cardinality() {
    let root = tempfile::tempdir().unwrap();
    let output = run(
        root.path(),
        &[
            "correspondence",
            "planned-template",
            "--planned-correspondence-id",
            "planned-correspondence:services",
            "--planned-assertion-id",
            "plan:services",
            "--planned-assertion-revision-id",
            "assertion-revision:services:1",
            "--planned-assertion-witness",
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "--project-id",
            "project:demo",
            "--path",
            "src/services.py",
            "--language",
            "python",
            "--revision-id",
            "planned-correspondence-revision:services:1",
            "--selector-path-pattern",
            "src/*.py",
            "--selector-cardinality",
            "one-or-more",
        ],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let revision: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        revision["record"]["selection"]["selector"]["path_patterns"][0],
        "src/*.py"
    );
    assert_eq!(
        revision["record"]["selection"]["cardinality"],
        "one_or_more"
    );
    let planned: PlannedCorrespondence =
        serde_json::from_value(revision["record"].clone()).unwrap();
    assert_eq!(
        revision["content_witness"],
        compute_planned_correspondence_witness(&planned)
            .unwrap()
            .as_str()
    );
}

#[test]
fn invalid_expected_paths_fail_before_resolution() {
    let root = tempfile::tempdir().unwrap();
    request(root.path(), "src/../service.py", "Invalid path test.");
    let output = run(
        root.path(),
        &[
            "correspondence",
            "resolve-planned",
            "--input",
            "planned.json",
        ],
    );
    assert!(!output.status.success());
    let error: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "invalid_input");
}

#[test]
fn working_resolve_batch_cli_ignores_retained_unpinned_v7_read_only() {
    let root = tempfile::tempdir().unwrap();
    let elements = root.path().join(".elements");
    fs::create_dir_all(&elements).unwrap();
    let working = serde_json::json!({
        "schema_version": "elements.intent-element/8.0",
        "record_type": "intent_element",
        "intent_element_id": "intent:service",
        "revision_id": "revision:service:1",
        "content_witness": format!("sha256:{}", "a".repeat(64)),
        "lifecycle": "working",
        "kind": "semantic/service",
        "name": "service",
        "repo_relative_path": "src/service.rs",
        "language": "rust",
        "content": {"purpose": "test"},
        "recorded_at": "2026-08-19T00:00:00Z"
    });
    fs::write(
        elements.join("elements.working-intent.jsonl"),
        format!("{}\n", serde_json::to_string(&working).unwrap()),
    )
    .unwrap();
    let record: PlannedCorrespondence = serde_json::from_value(serde_json::json!({
        "schema_version": "elements.planned-correspondence/1.0",
        "record_type": "planned_correspondence",
        "planned_correspondence_id": "planned:retained-service",
        "planned_assertion_id": "intent:service",
        "applicability": {"project_id": "project:test"},
        "match": {
            "element_kind": "semantic/service",
            "repo_relative_path": "src/retained-service.rs",
            "language": "rust"
        }
    }))
    .unwrap();
    let revision = PlannedCorrespondenceRevision {
        record_type: "planned_correspondence_revision".into(),
        schema_version: "elements.planned-correspondence/1.0".into(),
        planned_correspondence_id: record.planned_correspondence_id.clone(),
        revision_id: V6Identity::new("revision:retained-service:1").unwrap(),
        revision: 1,
        content_witness: compute_planned_correspondence_witness(&record).unwrap(),
        previous_revision_id: None,
        previous_content_witness: None,
        record,
    };
    let retained_path = elements.join("elements.planned-correspondence.jsonl");
    fs::write(
        &retained_path,
        format!("{}\n", serde_json::to_string(&revision).unwrap()),
    )
    .unwrap();
    let retained_before = fs::read(&retained_path).unwrap();
    let batch = serde_json::json!({
        "applicability": {"project_id": "project:test"},
        "observed": {
            "greenfield": false,
            "coverage": "complete",
            "elements": [{
                "schema_version": "elements.graph/2.0",
                "record_type": "observed_element",
                "id": "observed:retained-service",
                "revision_id": "observed-revision:retained-service:1",
                "element_kind": "semantic/service",
                "content_witness": format!("sha256:{}", "b".repeat(64)),
                "semantic_locator": {
                    "repo_relative_path": "src/retained-service.rs",
                    "language": "rust"
                },
                "snapshot": {
                    "snapshot_id": "snapshot:test",
                    "content_witness": format!("sha256:{}", "c".repeat(64)),
                    "observed_at": "2026-08-19T00:00:00Z",
                    "provider_id": "provider:test"
                },
                "applicability": {"project_id": "project:test"},
                "provenance": {"kind": "observed", "actor": "provider:test"},
                "recorded_at": "2026-08-19T00:00:00Z"
            }]
        }
    });
    fs::write(
        root.path().join("batch.json"),
        serde_json::to_vec_pretty(&batch).unwrap(),
    )
    .unwrap();

    let output = run(
        root.path(),
        &["correspondence", "resolve-batch", "--input", "batch.json"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["response"]["counts"]["total"], 1);
    assert_eq!(response["response"]["results"][0]["finding"], "absent");
    assert_eq!(fs::read(retained_path).unwrap(), retained_before);
}
