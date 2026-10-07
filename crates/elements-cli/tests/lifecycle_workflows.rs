use std::{
    collections::BTreeMap,
    ffi::OsStr,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const PROJECT_ID: &str = "project:demo";
const SELF_HOST_AUDIT: &str =
    include_str!("../../../docs/reviews/elements-lifecycle-self-host-audit.md");

struct Scenario {
    repository: tempfile::TempDir,
    temporary: tempfile::TempDir,
}

impl Scenario {
    fn go(name: &str, files: &[(&str, &str)]) -> Self {
        let repository = tempfile::tempdir().expect("isolated lifecycle repository");
        let temporary = tempfile::tempdir().expect("isolated lifecycle temporary authority");
        write(
            repository.path(),
            "go.mod",
            &format!("module example.com/{name}\n\ngo 1.23\n"),
        );
        for (path, contents) in files {
            write(repository.path(), path, contents);
        }
        git(repository.path(), &["init", "-q"]);
        git(
            repository.path(),
            &["config", "user.email", "lifecycle@example.com"],
        );
        git(
            repository.path(),
            &["config", "user.name", "Lifecycle Conformance"],
        );
        git(repository.path(), &["add", "."]);
        git(repository.path(), &["commit", "-qm", "scenario baseline"]);
        Self {
            repository,
            temporary,
        }
    }

    fn rust(name: &str, files: &[(&str, &str)]) -> Self {
        let repository = tempfile::tempdir().expect("isolated lifecycle repository");
        let temporary = tempfile::tempdir().expect("isolated lifecycle temporary authority");
        write(
            repository.path(),
            "Cargo.toml",
            &format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2024'\n"),
        );
        for (path, contents) in files {
            write(repository.path(), path, contents);
        }
        git(repository.path(), &["init", "-q"]);
        git(
            repository.path(),
            &["config", "user.email", "lifecycle@example.com"],
        );
        git(
            repository.path(),
            &["config", "user.name", "Lifecycle Conformance"],
        );
        git(repository.path(), &["add", "."]);
        git(repository.path(), &["commit", "-qm", "scenario baseline"]);
        Self {
            repository,
            temporary,
        }
    }

    fn root(&self) -> &Path {
        self.repository.path()
    }

    fn run<I, S>(&self, arguments: I) -> Output
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        Command::new(env!("CARGO_BIN_EXE_elr"))
            .current_dir(self.root())
            .env("TMPDIR", self.temporary.path())
            .args(arguments)
            .output()
            .expect("run lifecycle command")
    }

    fn json<I, S>(&self, arguments: I) -> serde_json::Value
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let output = self.run(arguments);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("machine JSON response")
    }

    fn succeeds<I, S>(&self, arguments: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let output = self.run(arguments);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn bootstrap(&self) {
        let first = self.json(["init", "--project-id", PROJECT_ID].map(OsStr::new));
        assert_eq!(first["status"], "initialized");
        assert_eq!(first["artifacts"].as_array().unwrap().len(), 4);
        let before = bootstrap_artifact_bytes(self.root());
        let retry = self.json(["init", "--project-id", PROJECT_ID].map(OsStr::new));
        assert_eq!(retry["status"], "already_initialized");
        assert_eq!(bootstrap_artifact_bytes(self.root()), before);
    }

    fn scaffold(&self) {
        assert!(
            !self
                .root()
                .join(".elements/elements.observations.jsonl")
                .exists()
        );
        self.succeeds(["scaffold"].map(OsStr::new));
        for path in [
            ".elements/elements.scaffold.jsonl",
            ".elements/elements.observations.jsonl",
            ".elements/elements.registry.jsonl",
        ] {
            assert!(self.root().join(path).is_file(), "{path}");
        }
        self.succeeds(["scaffold", "--check"].map(OsStr::new));
    }
}

fn write(root: &Path, path: &str, contents: &str) {
    let path = root.join(path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn git(root: &Path, arguments: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .output()
        .expect("run git fixture command");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn guide_fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/examples/elements-lifecycle")
        .join(name)
}

fn bootstrap_artifact_bytes(root: &Path) -> BTreeMap<String, Vec<u8>> {
    [
        "elements.project.json",
        "elements.v6.jsonl",
        "elements.changes.jsonl",
        ".gitignore",
    ]
    .into_iter()
    .map(|name| {
        (
            name.to_owned(),
            fs::read(root.join(".elements").join(name)).unwrap(),
        )
    })
    .collect()
}

fn elements_bytes(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, current: &Path, result: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut entries = fs::read_dir(current)
            .unwrap()
            .map(|entry| entry.unwrap())
            .collect::<Vec<_>>();
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            if path.is_dir() {
                visit(root, &path, result);
            } else {
                result.insert(
                    path.strip_prefix(root).unwrap().to_path_buf(),
                    fs::read(path).unwrap(),
                );
            }
        }
    }
    let elements = root.join(".elements");
    let mut result = BTreeMap::new();
    visit(&elements, &elements, &mut result);
    result
}

fn gate(
    scenario: &Scenario,
    request: &Path,
    decided_at: &str,
    applied_at: &str,
) -> serde_json::Value {
    let plan = scenario.json([
        OsStr::new("plan"),
        OsStr::new("--input"),
        request.as_os_str(),
    ]);
    let digest = plan["plan_digest"].as_str().unwrap();
    let decision = scenario.json(
        [
            "approve",
            digest,
            "--actor",
            "user:architect",
            "--reason",
            "reviewed exact lifecycle plan",
            "--decided-at",
            decided_at,
        ]
        .map(OsStr::new),
    );
    assert!(matches!(
        decision["status"].as_str(),
        Some("recorded" | "already_recorded")
    ));
    let applied = scenario.json(
        [
            "apply",
            digest,
            "--actor",
            "user:architect",
            "--applied-at",
            applied_at,
        ]
        .map(OsStr::new),
    );
    assert!(matches!(
        applied["status"].as_str(),
        Some("applied" | "already_applied")
    ));
    plan
}

fn propose_and_accept(
    scenario: &Scenario,
    proposal_name: &str,
    transition_tag: &str,
) -> serde_json::Value {
    let proposal = gate(
        scenario,
        &guide_fixture(proposal_name),
        "2026-07-30T12:04:00Z",
        "2026-07-30T12:05:00Z",
    );
    assert_eq!(proposal["record"]["lifecycle"], "proposed");
    let transition = serde_json::json!({
        "operation": "transition",
        "assertion_id": proposal["record"]["assertion_id"],
        "attribution": {
            "revision_id": format!("assertion-revision:{transition_tag}:accepted"),
            "recorded_at": "2026-07-30T12:10:00Z",
            "provenance": {
                "kind": "declared",
                "actor": "user:architect"
            }
        },
        "transition": {
            "kind": "accept",
            "review": {
                "actor": "user:architect",
                "authority_witness": proposal["record"]["content_witness"],
                "rationale": format!("reviewed-{transition_tag}")
            }
        }
    });
    let transition_path = scenario
        .root()
        .join(format!("{transition_tag}-accept.json"));
    fs::write(
        &transition_path,
        serde_json::to_vec_pretty(&transition).unwrap(),
    )
    .unwrap();
    let accepted = gate(
        scenario,
        &transition_path,
        "2026-07-30T12:11:00Z",
        "2026-07-30T12:12:00Z",
    );
    assert_eq!(accepted["record"]["lifecycle"], "accepted");
    accepted
}

fn reconciliation_items(response: &serde_json::Value) -> Vec<&serde_json::Value> {
    response["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == "reconciliation_projection")
        .collect()
}

fn registry_entry(root: &Path, repository_path: &str) -> serde_json::Value {
    fs::read_to_string(root.join(".elements/elements.registry.jsonl"))
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|record| {
            record["current_locator"]["repo_relative_path"] == repository_path
                || record["alias_locators"].as_array().is_some_and(|aliases| {
                    aliases.iter().any(|locator| {
                        locator["repo_relative_path"]
                            .as_str()
                            .is_some_and(|path| path == repository_path)
                    })
                })
        })
        .unwrap_or_else(|| panic!("registry entry for {repository_path}"))
}

fn native_intent(id: &str, revision: &str, name: &str) -> serde_json::Value {
    serde_json::json!({
        "schema_version": "elements.intent-element/8.0",
        "record_type": "intent_element",
        "intent_element_id": id,
        "revision_id": revision,
        "lifecycle": "working",
        "kind": "semantic/service",
        "name": name,
        "content": {"purpose": name},
        "recorded_at": "2026-09-01T00:00:00Z"
    })
}

fn run_with_stdin(root: &Path, arguments: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lifecycle command");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input)
        .expect("write lifecycle stdin");
    child.wait_with_output().expect("finish lifecycle command")
}

#[test]
fn native_working_intent_mutations_cover_file_stdin_dry_run_and_atomic_failure() {
    let scenario = Scenario::rust("native-intent-mutation", &[("src/lib.rs", "")]);
    scenario.bootstrap();
    let initial = serde_json::json!({
        "schema_version": "elements.working-intent.import.request/1.0",
        "elements": [
            native_intent("intent:first", "revision:first:1", "first"),
            native_intent("intent:second", "revision:second:1", "second")
        ]
    });
    write(
        scenario.root(),
        "initial.json",
        &serde_json::to_string(&initial).unwrap(),
    );
    let imported = scenario
        .json(["intent", "import", "--input", "initial.json", "--repo", "."].map(OsStr::new));
    assert_eq!(imported["summary"]["created"], 2);
    let initial_view =
        scenario.json(["intent", "view", "--working-intent", "--repo", "."].map(OsStr::new));
    assert_eq!(
        initial_view["view"]["elements"].as_array().unwrap().len(),
        2
    );
    assert_eq!(initial_view["view"]["elements"][0]["name"], "first");
    let authority = scenario
        .root()
        .join(".elements/elements.working-intent.jsonl");
    let before_preview = fs::read(&authority).unwrap();

    let update = serde_json::to_vec(&native_intent(
        "intent:first",
        "revision:first:2",
        "updated first",
    ))
    .unwrap();
    let preview = run_with_stdin(
        scenario.root(),
        &["intent", "upsert", "--stdin", "--dry-run"],
        &update,
    );
    assert!(preview.status.success());
    assert_eq!(fs::read(&authority).unwrap(), before_preview);
    let preview: serde_json::Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(preview["summary"]["updated"], 1);

    let applied = run_with_stdin(scenario.root(), &["intent", "upsert", "--stdin"], &update);
    assert!(applied.status.success());
    let applied: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(applied["summary"]["updated"], 1);
    write(
        scenario.root(),
        "update.json",
        &native_intent("intent:first", "revision:first:3", "file updated first").to_string(),
    );
    let file_upsert = scenario.json(["intent", "upsert", "--input", "update.json"].map(OsStr::new));
    assert_eq!(file_upsert["summary"]["updated"], 1);
    let third =
        serde_json::to_vec(&native_intent("intent:third", "revision:third:1", "third")).unwrap();
    let stdin_import = run_with_stdin(scenario.root(), &["intent", "import", "--stdin"], &third);
    assert!(stdin_import.status.success());
    let stdin_import: serde_json::Value = serde_json::from_slice(&stdin_import.stdout).unwrap();
    assert_eq!(stdin_import["summary"]["created"], 1);
    let resulting_view =
        scenario.json(["intent", "view", "--working-intent", "--repo", "."].map(OsStr::new));
    assert_eq!(
        resulting_view["view"]["elements"].as_array().unwrap().len(),
        3
    );
    assert_eq!(
        resulting_view["view"]["elements"][0]["name"],
        "file updated first"
    );
    let before_failure = fs::read(&authority).unwrap();

    let invalid_batch = serde_json::json!([
        native_intent("intent:third", "revision:third:1", "third"),
        {"record_type": "planned_element", "name": "legacy"}
    ]);
    let failed = run_with_stdin(
        scenario.root(),
        &["intent", "import", "--stdin"],
        &serde_json::to_vec(&invalid_batch).unwrap(),
    );
    assert!(!failed.status.success());
    assert_eq!(fs::read(&authority).unwrap(), before_failure);

    let help = scenario.run(["intent", "upsert", "--help"].map(OsStr::new));
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("Usage: elr intent upsert"));
    assert!(help.contains("elements.working-intent.jsonl"));
    let capabilities = scenario.json(["capabilities"].map(OsStr::new));
    for operation in ["architecture.intent.import", "architecture.intent.upsert"] {
        assert!(
            capabilities["operations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["operation_id"] == operation)
        );
    }
}

#[test]
fn native_working_intent_validation_covers_every_input_source_and_view_rules() {
    let scenario = Scenario::rust("native-intent-validation", &[("src/lib.rs", "")]);
    scenario.bootstrap();
    let valid = native_intent("intent:valid", "revision:valid:1", "valid");
    write(scenario.root(), "valid.json", &valid.to_string());
    scenario.succeeds(["intent", "upsert", "--input", "valid.json", "--repo", "."].map(OsStr::new));

    let default_file = scenario.json(["intent", "validate"].map(OsStr::new));
    assert_eq!(default_file["valid"], true);
    assert_eq!(default_file["record_count"], 1);
    let explicit_file =
        scenario.json(["intent", "validate", "--file", "valid.json"].map(OsStr::new));
    assert_eq!(explicit_file, default_file);
    let input = scenario.json(["intent", "validate", "--input", "valid.json"].map(OsStr::new));
    assert_eq!(input, default_file);
    let stdin = run_with_stdin(
        scenario.root(),
        &["intent", "validate", "--stdin"],
        valid.to_string().as_bytes(),
    );
    assert!(stdin.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&stdin.stdout).unwrap(),
        default_file
    );

    let mut invalid = valid;
    invalid["tombstone"] = serde_json::Value::Bool(true);
    let invalid_bytes = serde_json::to_vec(&invalid).unwrap();
    let invalid_validation = run_with_stdin(
        scenario.root(),
        &["intent", "validate", "--stdin"],
        &invalid_bytes,
    );
    assert!(!invalid_validation.status.success());
    assert!(invalid_validation.stderr.is_empty());
    let diagnostics: serde_json::Value =
        serde_json::from_slice(&invalid_validation.stdout).unwrap();
    assert_eq!(diagnostics["valid"], false);
    assert_eq!(
        diagnostics["diagnostics"][0]["code"],
        "v8.tombstone_content"
    );
    assert_eq!(diagnostics["diagnostics"][0]["field"], "content");
    assert_eq!(diagnostics["diagnostics"][0]["record_id"], "intent:valid");

    let legacy = run_with_stdin(
        scenario.root(),
        &["intent", "validate", "--stdin"],
        br#"{"record_type":"planned_element","name":"legacy"}"#,
    );
    assert!(!legacy.status.success());
    assert!(legacy.stdout.is_empty());
    let legacy_error: serde_json::Value = serde_json::from_slice(&legacy.stderr).unwrap();
    assert_eq!(legacy_error["error"]["kind"], "invalid_input");
    assert!(
        legacy_error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Specification 8")
    );

    write(
        scenario.root(),
        ".elements/elements.working-intent.jsonl",
        &invalid.to_string(),
    );
    let invalid_view =
        scenario.run(["intent", "view", "--working-intent", "--repo", "."].map(OsStr::new));
    assert!(!invalid_view.status.success());
    assert!(
        String::from_utf8_lossy(&invalid_view.stderr).contains("v8.tombstone_content"),
        "{}",
        String::from_utf8_lossy(&invalid_view.stderr)
    );

    let help = scenario.run(["intent", "validate", "--help"].map(OsStr::new));
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(help.contains("Usage: elr intent validate"));
    assert!(help.contains("elements.working-intent.jsonl"));
    assert!(help.contains("Specification 8"));
}

#[test]
fn native_working_intent_upsert_requires_initialized_store_for_both_modes() {
    let scenario = Scenario::rust("native-intent-upsert-guard", &[("src/lib.rs", "")]);
    let value = native_intent("intent:guard", "revision:guard:1", "guard");
    write(scenario.root(), "intent.json", &value.to_string());

    for arguments in [
        &["intent", "upsert", "--input", "intent.json", "--dry-run"][..],
        &["intent", "upsert", "--input", "intent.json"][..],
    ] {
        let failed = scenario.run(arguments.iter().map(OsStr::new));
        assert!(!failed.status.success());
        let stderr = String::from_utf8_lossy(&failed.stderr);
        assert!(
            stderr.contains("requires an initialized Elements store"),
            "{stderr}"
        );
        assert!(!scenario.root().join(".elements").exists());
    }

    scenario.bootstrap();
    scenario.succeeds(["intent", "upsert", "--input", "intent.json", "--dry-run"].map(OsStr::new));
    assert!(
        !scenario
            .root()
            .join(".elements/elements.working-intent.jsonl")
            .exists()
    );
    scenario.succeeds(["intent", "upsert", "--input", "intent.json"].map(OsStr::new));
    assert!(
        scenario
            .root()
            .join(".elements/elements.working-intent.jsonl")
            .is_file()
    );
}

#[test]
fn authored_semantic_package_resolves_through_native_cli_without_acceptance() {
    let scenario = Scenario::go(
        "authored-package",
        &[(
            "internal/apply/apply.go",
            "package apply\n\nfunc Apply() {}\n",
        )],
    );
    scenario.bootstrap();
    scenario.scaffold();

    let intent = serde_json::json!({
        "schema_version": "elements.intent-element/8.0",
        "record_type": "intent_element",
        "intent_element_id": "intent:apply",
        "revision_id": "revision:apply:1",
        "lifecycle": "working",
        "project_id": PROJECT_ID,
        "kind": "semantic/package",
        "observed_kind": "package",
        "name": "apply",
        "repo_relative_path": "internal/apply",
        "language": "go",
        "scope": {},
        "tombstone": false,
        "content": {"purpose": "apply package"},
        "recorded_at": "2026-09-06T00:00:00Z"
    });
    write(scenario.root(), "apply-intent.json", &intent.to_string());
    let validation =
        scenario.json(["intent", "validate", "--input", "apply-intent.json"].map(OsStr::new));
    assert_eq!(validation["valid"], true);
    scenario.succeeds(
        [
            "intent",
            "upsert",
            "--repo",
            ".",
            "--input",
            "apply-intent.json",
        ]
        .map(OsStr::new),
    );

    let request = serde_json::json!({
        "applicability": {"project_id": PROJECT_ID},
        "observation": {"source": "repository_current"},
        "page": {"limit": 32}
    });
    let output = run_with_stdin(
        scenario.root(),
        &["correspondence", "resolve-batch", "--repo", ".", "--stdin"],
        request.to_string().as_bytes(),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["response"]["counts"]["total"], 1);
    assert_eq!(response["response"]["results"][0]["finding"], "matched");
    assert_eq!(
        response["response"]["results"][0]["intent_lifecycle"],
        "working"
    );
    let candidates = response["response"]["results"][0]["observation"]["candidate_ids"]
        .as_array()
        .unwrap();
    assert_eq!(candidates.len(), 1);
    let observed_id = fs::read_to_string(
        scenario
            .root()
            .join(".elements/elements.observations.jsonl"),
    )
    .unwrap()
    .lines()
    .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
    .find(|record| {
        record["element_kind"] == "package"
            && (record["semantic_locator"]["repo_relative_path"] == "internal/apply"
                || record["semantic_locator"]["package_path"] == "internal/apply")
    })
    .expect("observed Go package")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(candidates[0], observed_id);
    assert!(
        !scenario
            .root()
            .join(".elements/elements.intent-acceptance.jsonl")
            .exists()
    );
}

#[test]
fn greenfield_growth_is_bootstrapped_reviewed_reconciled_and_explained_explicitly() {
    let scenario = Scenario::rust("greenfield", &[("src/lib.rs", "pub fn skeleton() {}\n")]);
    scenario.bootstrap();
    scenario.scaffold();

    let proposed = gate(
        &scenario,
        &guide_fixture("node-proposal.json"),
        "2026-07-30T12:04:00Z",
        "2026-07-30T12:05:00Z",
    );
    assert_eq!(proposed["record"]["lifecycle"], "proposed");
    let accepted = gate(
        &scenario,
        &guide_fixture("accept-node.json"),
        "2026-07-30T12:11:00Z",
        "2026-07-30T12:12:00Z",
    );
    assert_eq!(accepted["record"]["lifecycle"], "accepted");
    let retained = fs::read_to_string(scenario.root().join(".elements/elements.v6.jsonl")).unwrap();
    assert!(retained.contains("\"lifecycle\":\"accepted\""));
    assert!(
        !scenario
            .root()
            .join(".elements/elements.intent.jsonl")
            .exists(),
        "primary v6 review must not revive the compatibility intent stream"
    );

    let before = elements_bytes(scenario.root());
    let bare = scenario.json(["reconcile"].map(OsStr::new));
    assert_eq!(elements_bytes(scenario.root()), before);
    let items = reconciliation_items(&bare);
    assert!(!items.is_empty());
    assert!(items.iter().all(|item| {
        item["value"]["record"]["state"] == "indeterminate" && item["value"]["hard_gate"] == false
    }));
    assert!(items.iter().any(|item| {
        item["value"]["record"]["subcode"] == "node.zero_counterparts_incomplete_coverage"
    }));

    let explainable = scenario.json(["reconcile", "--explainable"].map(OsStr::new));
    assert_eq!(elements_bytes(scenario.root()), before);
    assert_eq!(explainable["bundle"]["retention"], "ephemeral");
    let bundle_path = PathBuf::from(explainable["bundle"]["path"].as_str().unwrap());
    assert!(bundle_path.starts_with(scenario.temporary.path()));
    assert!(!bundle_path.starts_with(scenario.root()));
    let revision = reconciliation_items(&explainable)[0]["value"]["record"]["revision_id"]
        .as_str()
        .unwrap();
    let explained = scenario.json([
        OsStr::new("explain"),
        OsStr::new(revision),
        OsStr::new("--from"),
        bundle_path.as_os_str(),
    ]);
    assert_eq!(
        explained["bundle"]["content_witness"],
        explainable["bundle"]["content_witness"]
    );
}

#[test]
fn untracked_brownfield_delta_stays_open_world_and_missing_or_stale_evidence_is_explicit() {
    let scenario = Scenario::rust(
        "brownfield",
        &[
            ("src/lib.rs", "pub mod existing;\n"),
            ("src/existing.rs", "pub fn existing() {}\n"),
        ],
    );
    scenario.bootstrap();
    scenario.scaffold();

    let unplanned = scenario.json(["reconcile"].map(OsStr::new));
    assert!(reconciliation_items(&unplanned).is_empty());
    write(
        scenario.root(),
        "src/feature.rs",
        "pub fn brownfield_feature() {}\n",
    );
    write(
        scenario.root(),
        "src/lib.rs",
        "pub mod existing;\npub mod feature;\n",
    );
    let observations_before = fs::read(
        scenario
            .root()
            .join(".elements/elements.observations.jsonl"),
    )
    .unwrap();
    assert_eq!(
        fs::read(
            scenario
                .root()
                .join(".elements/elements.observations.jsonl")
        )
        .unwrap(),
        observations_before,
        "source edits must not implicitly refresh observations"
    );
    scenario.succeeds(["scaffold"].map(OsStr::new));
    assert_ne!(
        fs::read(
            scenario
                .root()
                .join(".elements/elements.observations.jsonl")
        )
        .unwrap(),
        observations_before
    );
    assert!(reconciliation_items(&scenario.json(["reconcile"].map(OsStr::new))).is_empty());

    propose_and_accept(&scenario, "node-proposal.json", "brownfield");
    let current = scenario.json(["reconcile"].map(OsStr::new));
    assert_eq!(current["freshness"]["status"], "current");
    assert!(reconciliation_items(&current).iter().all(|item| {
        item["value"]["record"]["state"] == "indeterminate" && item["value"]["hard_gate"] == false
    }));

    let observations = scenario
        .root()
        .join(".elements/elements.observations.jsonl");
    let held = scenario.root().join("observations-explicitly-unavailable");
    fs::rename(&observations, &held).unwrap();
    let missing = scenario.json(["reconcile"].map(OsStr::new));
    assert_eq!(missing["freshness"]["status"], "indeterminate");
    assert!(reconciliation_items(&missing).iter().all(|item| {
        item["value"]["record"]["state"] == "indeterminate" && item["value"]["hard_gate"] == false
    }));
    fs::rename(&held, &observations).unwrap();

    write(
        scenario.root(),
        "src/feature.rs",
        "pub fn brownfield_feature_changed() {}\n",
    );
    let stale = scenario.json(["reconcile"].map(OsStr::new));
    assert_eq!(stale["freshness"]["status"], "stale");
    assert!(reconciliation_items(&stale).iter().all(|item| {
        matches!(
            item["value"]["record"]["state"].as_str(),
            Some("stale" | "indeterminate")
        ) && item["value"]["hard_gate"] == false
    }));
}

#[test]
fn transformative_reuse_preserves_identity_and_records_removed_structure_as_a_tombstone() {
    let scenario = Scenario::rust(
        "reuse",
        &[
            (
                "src/lib.rs",
                "pub mod retained;\npub mod replace_me;\npub mod remove_me;\n",
            ),
            ("src/retained.rs", "pub fn retained() {}\n"),
            ("src/replace_me.rs", "pub fn reusable() {}\n"),
            ("src/remove_me.rs", "pub fn removed() {}\n"),
        ],
    );
    scenario.bootstrap();
    scenario.scaffold();
    let retained_before = registry_entry(scenario.root(), "src/retained.rs");
    let replaced_before = registry_entry(scenario.root(), "src/replace_me.rs");
    let removed_before = registry_entry(scenario.root(), "src/remove_me.rs");

    fs::rename(
        scenario.root().join("src/replace_me.rs"),
        scenario.root().join("src/replacement.rs"),
    )
    .unwrap();
    fs::rename(
        scenario.root().join("src/remove_me.rs"),
        scenario.temporary.path().join("removed-but-preserved.rs"),
    )
    .unwrap();
    write(
        scenario.root(),
        "src/lib.rs",
        "pub mod retained;\npub mod replacement;\n",
    );
    scenario.succeeds(["scaffold"].map(OsStr::new));

    let retained_after = registry_entry(scenario.root(), "src/retained.rs");
    let replaced_after = registry_entry(scenario.root(), "src/replacement.rs");
    let removed_after = registry_entry(scenario.root(), "src/remove_me.rs");
    assert_eq!(retained_after["id"], retained_before["id"]);
    assert_eq!(replaced_after["id"], replaced_before["id"]);
    assert_eq!(removed_after["id"], removed_before["id"]);
    assert!(
        replaced_after["alias_locators"]
            .as_array()
            .unwrap()
            .iter()
            .any(|locator| locator["repo_relative_path"] == "src/replace_me.rs")
    );

    let removed_id = removed_before["id"].as_str().unwrap();
    let deletion = serde_json::json!({
        "schema_version": "elements.change/3.0",
        "record_type": "element_change",
        "change_id": "change:reuse-delete",
        "revision": 1,
        "action": "delete",
        "reason": "Remove the superseded brownfield implementation",
        "element_ids": [removed_id],
        "affected_observed_targets": [{
            "target_kind": "element",
            "observed_element_id": removed_id,
            "before_state_witness":
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }],
        "provenance": "imported",
        "producer": "lifecycle-conformance",
        "recorded_at": "2026-07-30T13:00:00Z",
        "applicability": {"project_id": PROJECT_ID},
        "outcome": "completed"
    });
    fs::write(
        scenario.root().join("delete-change.json"),
        serde_json::to_vec_pretty(&deletion).unwrap(),
    )
    .unwrap();
    let dry_run = scenario.json(
        [
            "change",
            "append",
            "--input",
            "delete-change.json",
            "--dry-run",
        ]
        .map(OsStr::new),
    );
    assert_eq!(dry_run["dry_run"], true);
    let appended =
        scenario.json(["change", "append", "--input", "delete-change.json"].map(OsStr::new));
    assert_eq!(appended["native_id"], "change:reuse-delete");
    assert_eq!(appended["dry_run"], false);
    let inspected =
        scenario.json(["change", "inspect", "--id", "change:reuse-delete"].map(OsStr::new));
    assert!(
        inspected["tombstoned_element_ids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|id| id == removed_id)
    );
    assert_eq!(
        inspected["effective_changes"][0]["effective"]["action"],
        "delete"
    );
}

#[test]
fn steady_state_feature_evolution_uses_impact_refresh_review_and_change_provenance() {
    let scenario = Scenario::rust("steady", &[("src/lib.rs", "pub fn stable() {}\n")]);
    scenario.bootstrap();
    scenario.scaffold();
    propose_and_accept(&scenario, "node-proposal.json", "steady");
    let authored_before = fs::read(scenario.root().join(".elements/elements.v6.jsonl")).unwrap();
    let observations_before = fs::read(
        scenario
            .root()
            .join(".elements/elements.observations.jsonl"),
    )
    .unwrap();

    write(
        scenario.root(),
        "src/lib.rs",
        "pub fn stable() {}\npub fn tracked_feature() {}\n",
    );
    let impact = scenario.json(["impact"].map(OsStr::new));
    assert_eq!(impact["operation_id"], "structural.impact");
    assert_eq!(
        fs::read(
            scenario
                .root()
                .join(".elements/elements.observations.jsonl")
        )
        .unwrap(),
        observations_before
    );
    scenario.succeeds(["scaffold"].map(OsStr::new));
    assert_ne!(
        fs::read(
            scenario
                .root()
                .join(".elements/elements.observations.jsonl")
        )
        .unwrap(),
        observations_before
    );
    assert_eq!(
        fs::read(scenario.root().join(".elements/elements.v6.jsonl")).unwrap(),
        authored_before,
        "observation refresh must not rewrite reviewed architecture"
    );

    let source_id = registry_entry(scenario.root(), "src/lib.rs")["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let change = serde_json::json!({
        "schema_version": "elements.change/3.0",
        "record_type": "element_change",
        "change_id": "change:steady-feature",
        "revision": 1,
        "action": "extend",
        "reason": "Implement the tracked feature",
        "element_ids": [&source_id],
        "affected_observed_targets": [{
            "target_kind": "element",
            "observed_element_id": &source_id,
            "after_state_witness":
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        }],
        "bead_refs": [{
            "reference_version": "4.0",
            "provider": "beads",
            "record_kind": "issue",
            "native_id": "work:steady-feature"
        }],
        "provenance": "managed",
        "producer": "lifecycle-conformance",
        "recorded_at": "2026-07-30T14:00:00Z",
        "applicability": {"project_id": PROJECT_ID},
        "outcome": "completed"
    });
    fs::write(
        scenario.root().join("feature-change.json"),
        serde_json::to_vec_pretty(&change).unwrap(),
    )
    .unwrap();
    let appended =
        scenario.json(["change", "append", "--input", "feature-change.json"].map(OsStr::new));
    assert_eq!(appended["native_id"], "change:steady-feature");
    assert_eq!(appended["dry_run"], false);
    assert_eq!(appended["advisories"][0]["code"], "goals_evidence_review");
    let reconciled = scenario.json(["reconcile"].map(OsStr::new));
    assert_eq!(reconciled["freshness"]["status"], "current");
    assert!(!reconciliation_items(&reconciled).is_empty());
}

#[test]
fn architecture_preserving_move_heavy_refactor_rotates_locators_without_changing_intent() {
    let scenario = Scenario::rust(
        "refactor",
        &[
            (
                "src/lib.rs",
                "pub mod alpha;\npub mod beta;\npub mod duplicate_a;\npub mod duplicate_b;\n",
            ),
            ("src/alpha.rs", "pub fn alpha() {}\n"),
            ("src/beta.rs", "pub fn beta() {}\n"),
            ("src/duplicate_a.rs", "pub fn identical() {}\n"),
            ("src/duplicate_b.rs", "pub fn identical() {}\n"),
        ],
    );
    scenario.bootstrap();
    scenario.scaffold();
    let alpha = registry_entry(scenario.root(), "src/alpha.rs");
    let beta = registry_entry(scenario.root(), "src/beta.rs");
    let duplicate_a = registry_entry(scenario.root(), "src/duplicate_a.rs");
    let duplicate_b = registry_entry(scenario.root(), "src/duplicate_b.rs");
    assert_ne!(
        duplicate_a["id"], duplicate_b["id"],
        "equal file contents must not collapse current identities"
    );
    let authored_before = fs::read(scenario.root().join(".elements/elements.v6.jsonl")).unwrap();

    fs::create_dir_all(scenario.root().join("src/moved")).unwrap();
    fs::rename(
        scenario.root().join("src/alpha.rs"),
        scenario.root().join("src/moved/alpha.rs"),
    )
    .unwrap();
    fs::rename(
        scenario.root().join("src/beta.rs"),
        scenario.root().join("src/moved/beta.rs"),
    )
    .unwrap();
    write(
        scenario.root(),
        "src/lib.rs",
        concat!(
            "#[path = \"moved/alpha.rs\"] pub mod alpha;\n",
            "#[path = \"moved/beta.rs\"] pub mod beta;\n",
            "pub mod duplicate_a;\npub mod duplicate_b;\n"
        ),
    );
    let impact = scenario.json(["impact"].map(OsStr::new));
    assert_eq!(impact["operation_id"], "structural.impact");
    scenario.succeeds(["scaffold"].map(OsStr::new));
    let moved_alpha = registry_entry(scenario.root(), "src/moved/alpha.rs");
    let moved_beta = registry_entry(scenario.root(), "src/moved/beta.rs");
    assert_eq!(moved_alpha["id"], alpha["id"]);
    assert_eq!(moved_beta["id"], beta["id"]);
    assert!(
        moved_alpha["alias_locators"]
            .as_array()
            .unwrap()
            .iter()
            .any(|locator| locator["repo_relative_path"] == "src/alpha.rs")
    );
    assert!(
        moved_beta["alias_locators"]
            .as_array()
            .unwrap()
            .iter()
            .any(|locator| locator["repo_relative_path"] == "src/beta.rs")
    );
    assert_eq!(
        fs::read(scenario.root().join(".elements/elements.v6.jsonl")).unwrap(),
        authored_before
    );
    assert!(reconciliation_items(&scenario.json(["reconcile"].map(OsStr::new))).is_empty());
}

#[test]
fn ci_verification_is_read_only_and_applies_policy_only_to_typed_results() {
    let scenario = Scenario::rust("ci", &[("src/lib.rs", "pub fn release_candidate() {}\n")]);
    scenario.bootstrap();
    scenario.scaffold();
    propose_and_accept(&scenario, "node-proposal.json", "ci");
    let before = elements_bytes(scenario.root());
    scenario.succeeds(["scaffold", "--check"].map(OsStr::new));
    let response = scenario.json(["reconcile"].map(OsStr::new));
    assert_eq!(elements_bytes(scenario.root()), before);

    let allowed_states = [
        "satisfied",
        "missing",
        "violated",
        "ambiguous",
        "indeterminate",
        "stale",
        "not_applicable",
        "superseded",
    ];
    let results = reconciliation_items(&response);
    assert!(!results.is_empty());
    let consumer_allows_release = results.iter().all(|item| {
        let state = item["value"]["record"]["state"].as_str().unwrap();
        allowed_states.contains(&state)
            && item["value"]["hard_gate"]
                .as_bool()
                .is_some_and(|gate| !gate)
    });
    assert!(
        consumer_allows_release,
        "this fixture's explicit CI consumer policy should pass"
    );
    assert!(response.get("commit_policy").is_none());
    assert!(response.get("release_policy").is_none());
    assert!(
        response["authority"]["unsupported_authority_claims"]
            .as_array()
            .unwrap()
            .iter()
            .any(|claim| claim == "authorization")
    );
}

#[test]
fn self_host_audit_records_exact_current_conservative_evidence() {
    assert!(!SELF_HOST_AUDIT.contains("FINAL_"));
    for evidence in [
        "All 91 are accepted migrated",
        "contains no reviewed `correspondence_revision`",
        "`freshness.status:\"current\"`",
        "`subcode:\"endpoint.no_current_counterpart\"`",
        "| Artifact SHA-256 |",
        "| JSONL records |",
        "one compact aggregate source witness",
        "before and after digests were both",
        "## Durable checkpoint scale and retention",
        "observed increment of 454,780 bytes",
        "added zero bytes",
        "historical explanation remained byte-identical",
        "check leaves registry bytes unchanged",
    ] {
        assert!(
            SELF_HOST_AUDIT.contains(evidence),
            "self-host audit lost exact evidence {evidence}"
        );
    }
}
