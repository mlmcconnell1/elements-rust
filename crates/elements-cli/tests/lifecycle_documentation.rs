use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const GUIDE: &str = include_str!("../../../docs/elements-lifecycle.md");

fn run<I, S>(root: &Path, arguments: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run documented elr command")
}

fn success<I, S>(root: &Path, arguments: I) -> serde_json::Value
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = run(root, arguments);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    if output.stdout.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&output.stdout).into_owned())
        })
    }
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/examples/elements-lifecycle")
        .join(name)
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

#[test]
fn guide_keeps_the_six_scenarios_boundaries_and_current_commands_visible() {
    for heading in [
        "## 1. Greenfield development",
        "## 2. First-time, untracked brownfield feature addition",
        "## 3. Transformative brownfield reuse",
        "## 4. Steady-state Elements-managed evolution",
        "## 5. Architecture-preserving maintenance and refactor",
        "## 6. CI and release verification",
    ] {
        assert!(
            GUIDE.contains(heading),
            "missing lifecycle scenario {heading}"
        );
    }
    for authority in ["Goals", "Elements", "Beads", "Rosetta"] {
        assert!(
            GUIDE.matches(authority).count() >= 7,
            "{authority} boundary is not explicit in every scenario"
        );
    }
    for command in [
        "elr init",
        "elr scaffold",
        "elr node",
        "elr graph",
        "elr plan",
        "elr approve",
        "elr apply",
        "elr impact",
        "elr reconcile --explainable",
        "elr reconcile --bundle",
        "elr reconcile --retain",
        "elr checkpoint list",
        "elr explain \"$REVISION_ID\" --from",
        "elr change append",
        "elr change inspect",
        "elr change resolve",
    ] {
        assert!(GUIDE.contains(command), "missing primary command {command}");
    }
    for policy in [
        "open-world",
        "membership:\"exhaustive\"",
        "confirmed absence",
        "action:\"delete\"",
        "hard_gate",
        "process exit status",
        "Routine reconciliation remains ephemeral.",
        "canonical retained checkpoint authority",
        "non-canonical evidence",
        "compatibility-only",
        "### Mutation receipt byte counts and locks",
        "total byte\nlength of the authoritative stream after the successful application",
        "not the number of bytes appended",
        "persistent\nprocess-coordination files named `*.lock`",
    ] {
        assert!(GUIDE.contains(policy), "missing lifecycle policy {policy}");
    }
    assert!(
        GUIDE.contains("elr change append --input change.json >change-result.json\nCHANGE_ID=$(jq")
    );
}

#[test]
fn guide_defines_durable_checkpoint_workflows_without_foreign_authority_claims() {
    for workflow in [
        "### Durable baseline checkpoint workflow",
        "### Durable architectural milestone checkpoint workflow",
        "### Durable release checkpoint workflow",
        "### Durable migration checkpoint workflow",
        "### Durable Element-change checkpoint workflow",
    ] {
        assert!(
            GUIDE.contains(workflow),
            "missing durable lifecycle workflow {workflow}"
        );
    }
    for contract in [
        ".elements/elements.reconciliation-checkpoints.jsonl",
        "reconcile --retain --from",
        "--expected-checkpoint-source-witness",
        "retained_reconciliation_id",
        "retained_revision_id",
        "retained_content_witness",
        "does not establish Goal fulfillment",
        "does not establish Bead completion",
        "does not define or authorize release policy",
    ] {
        assert!(
            GUIDE.contains(contract),
            "missing durable lifecycle contract {contract}"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)] // One copy-paste workflow proves the linked guide inputs together.
fn documented_requests_and_primary_commands_execute_in_an_isolated_repository() {
    let root = tempfile::tempdir().expect("isolated documentation repository");
    fs::create_dir(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("Cargo.toml"),
        "[package]\nname='demo'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "pub mod api { pub fn call() {} }\n",
    )
    .unwrap();
    git(root.path(), &["init", "-q"]);
    git(root.path(), &["config", "user.email", "test@example.com"]);
    git(
        root.path(),
        &["config", "user.name", "Lifecycle Documentation"],
    );
    git(root.path(), &["add", "Cargo.toml", "src/lib.rs"]);
    git(root.path(), &["commit", "-qm", "initial"]);

    let initialized = success(
        root.path(),
        ["init", "--project-id", "project:demo"].map(OsStr::new),
    );
    assert_eq!(initialized["status"], "initialized");
    success(root.path(), ["scaffold"].map(OsStr::new));
    success(root.path(), ["scaffold", "--check"].map(OsStr::new));
    success(root.path(), ["summary"].map(OsStr::new));
    success(root.path(), ["node", "src/lib.rs"].map(OsStr::new));
    success(root.path(), ["graph", "src/lib.rs"].map(OsStr::new));

    fs::write(
        root.path().join("src/lib.rs"),
        "pub mod api { pub fn call() {} pub fn added() {} }\n",
    )
    .unwrap();
    let impact = success(root.path(), ["impact"].map(OsStr::new));
    assert_eq!(impact["operation_id"], "structural.impact");

    for (name, kind) in [
        ("node-proposal.json", "node"),
        ("relationship-proposal.json", "relationship"),
        ("placement-proposal.json", "placement"),
        ("cardinality-proposal.json", "cardinality"),
    ] {
        let request = fixture(name);
        let preview = success(
            root.path(),
            [
                OsStr::new("plan"),
                OsStr::new("--input"),
                request.as_os_str(),
                OsStr::new("--ephemeral"),
            ],
        );
        assert_eq!(preview["operation"], "propose");
        assert_eq!(preview["record"]["target"]["kind"], kind);
        assert_eq!(preview["record"]["lifecycle"], "proposed");
    }

    let mut invalid: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture("node-proposal.json")).unwrap()).unwrap();
    invalid["proposal"]["unexpected"] = serde_json::Value::Bool(true);
    fs::write(
        root.path().join("invalid-proposal.json"),
        serde_json::to_vec_pretty(&invalid).unwrap(),
    )
    .unwrap();
    let rejected = run(
        root.path(),
        ["plan", "--input", "invalid-proposal.json", "--ephemeral"].map(OsStr::new),
    );
    assert!(
        !rejected.status.success(),
        "unknown proposal field was accepted"
    );
    let error: serde_json::Value = serde_json::from_slice(&rejected.stderr).unwrap();
    assert_eq!(error["error"]["kind"], "invalid_input");

    let proposal = success(
        root.path(),
        [
            OsStr::new("plan"),
            OsStr::new("--input"),
            fixture("node-proposal.json").as_os_str(),
        ],
    );
    let proposal_digest = proposal["plan_digest"].as_str().unwrap();
    success(
        root.path(),
        [
            "approve",
            proposal_digest,
            "--actor",
            "user:architect",
            "--reason",
            "reviewed the complete exact plan",
            "--decided-at",
            "2026-07-30T12:04:00Z",
        ]
        .map(OsStr::new),
    );
    success(
        root.path(),
        [
            "apply",
            proposal_digest,
            "--actor",
            "user:architect",
            "--applied-at",
            "2026-07-30T12:05:00Z",
        ]
        .map(OsStr::new),
    );

    let acceptance = success(
        root.path(),
        [
            OsStr::new("plan"),
            OsStr::new("--input"),
            fixture("accept-node.json").as_os_str(),
        ],
    );
    assert_eq!(acceptance["record"]["lifecycle"], "accepted");
    let acceptance_digest = acceptance["plan_digest"].as_str().unwrap();
    success(
        root.path(),
        [
            "approve",
            acceptance_digest,
            "--actor",
            "user:architect",
            "--reason",
            "accept the witnessed assertion",
            "--decided-at",
            "2026-07-30T12:11:00Z",
        ]
        .map(OsStr::new),
    );
    success(
        root.path(),
        [
            "apply",
            acceptance_digest,
            "--actor",
            "user:architect",
            "--applied-at",
            "2026-07-30T12:12:00Z",
        ]
        .map(OsStr::new),
    );

    success(root.path(), ["scaffold"].map(OsStr::new));
    let bare = success(root.path(), ["reconcile"].map(OsStr::new));
    let projections = bare["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["kind"] == "reconciliation_projection")
        .collect::<Vec<_>>();
    for projection in &projections {
        assert!(projection["value"]["hard_gate"].is_boolean());
        assert!(matches!(
            projection["value"]["record"]["state"].as_str(),
            Some(
                "satisfied"
                    | "missing"
                    | "violated"
                    | "ambiguous"
                    | "indeterminate"
                    | "stale"
                    | "not_applicable"
                    | "superseded"
            )
        ));
    }

    let retained = tempfile::tempdir().expect("isolated retained explanation authority");
    fs::create_dir(retained.path().join(".elements")).unwrap();
    fs::write(
        retained.path().join(".elements/elements.project.json"),
        "{\"schema_version\":\"elements.project/1.0\",\"provider\":\"elements\",\"project_id\":\"project:test\"}\n",
    )
    .unwrap();
    fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/specification-v6/wire-contracts.jsonl"),
        retained.path().join(".elements/elements.v6.jsonl"),
    )
    .unwrap();
    fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/specification-v6/change-anchors.jsonl"),
        retained.path().join(".elements/elements.changes.jsonl"),
    )
    .unwrap();
    let bundle_path = retained.path().join("reconcile.bundle.json");
    let bundled = success(
        retained.path(),
        [
            OsStr::new("reconcile"),
            OsStr::new("--bundle"),
            bundle_path.as_os_str(),
        ],
    );
    assert_eq!(bundled["bundle"]["retention"], "ephemeral");
    let revision_id = bundled["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["kind"] == "reconciliation_projection")
        .unwrap()["value"]["record"]["revision_id"]
        .as_str()
        .unwrap();
    let explained = success(
        retained.path(),
        [
            OsStr::new("explain"),
            OsStr::new(revision_id),
            OsStr::new("--from"),
            bundle_path.as_os_str(),
        ],
    );
    assert_eq!(explained["bundle"]["retention"], "ephemeral");

    let checkpoint = success(retained.path(), ["reconcile", "--retain"].map(OsStr::new));
    assert_eq!(
        checkpoint["schema_version"],
        "elements.retained_reconciliation_checkpoint_receipt/1.0"
    );
    assert_eq!(checkpoint["authority"], "retained_checkpoint_revision");
    let retained_revision_id = checkpoint["reconciliation_mappings"][0]["retained_revision_id"]
        .as_str()
        .unwrap();
    let discovered = success(
        retained.path(),
        ["checkpoint", "list", "--records"].map(OsStr::new),
    );
    assert_eq!(discovered["authority"], "retained_checkpoint_revision");
    assert!(
        discovered["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["value"]["retained_revision_id"] == retained_revision_id)
    );
    let explained = success(
        retained.path(),
        ["explain", retained_revision_id].map(OsStr::new),
    );
    assert_eq!(explained["authority"], "retained_checkpoint_revision");
}
