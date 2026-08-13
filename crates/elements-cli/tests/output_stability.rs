use std::{path::PathBuf, process::Command};

fn run(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elements-rust"))
        .args(arguments)
        .output()
        .expect("run elements-rust")
}

fn run_elr(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elr"))
        .args(arguments)
        .output()
        .expect("run elr")
}

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ccsm/minimal.jsonl")
}

#[test]
fn canonical_reads_are_byte_stable_and_keep_stderr_clean() {
    let dataset = fixture();
    for arguments in [
        vec![
            "summary",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "search",
            "loader",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "node",
            "file:pkg/loader/ccsm.go",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "graph",
            "file:pkg/loader/ccsm.go",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "cycles",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
        vec![
            "layers",
            "--dataset",
            dataset.to_str().unwrap(),
            "--compact",
        ],
    ] {
        let first = run(&arguments);
        let second = run(&arguments);
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        assert_eq!(first.stdout, second.stdout);
        assert!(first.stderr.is_empty());
        let value: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
        assert!(
            value["operation_id"]
                .as_str()
                .unwrap()
                .starts_with("structural.")
        );
    }
}

#[test]
fn installed_elr_alias_has_structural_json_output_parity() {
    let dataset = fixture();
    let arguments = [
        "summary",
        "--dataset",
        dataset.to_str().unwrap(),
        "--compact",
    ];
    let canonical = run(&arguments);
    let alias = run_elr(&arguments);
    assert!(canonical.status.success());
    assert!(alias.status.success());
    assert_eq!(canonical.stdout, alias.stdout);
    assert_eq!(canonical.stderr, alias.stderr);
    assert!(serde_json::from_slice::<serde_json::Value>(&alias.stdout).is_ok());
}

#[test]
fn retired_transports_are_rejected_without_stdout_pollution() {
    for arguments in [
        vec!["--robot-summary"],
        vec!["--robot-context", "loader"],
        vec!["--robot-v6-workflow", "request.json"],
        vec!["automation", "capabilities"],
        vec!["enrich", "policy"],
    ] {
        let output = run(&arguments);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
#[allow(clippy::too_many_lines)] // Keeps the complete first-class help/switch matrix auditable.
fn enrich_is_a_first_class_command_with_complete_help() {
    let top = run(&["--help"]);
    assert!(top.status.success());
    assert!(top.stderr.is_empty());
    let top_help = String::from_utf8(top.stdout).unwrap();
    assert!(top_help.lines().any(|line| {
        line.split_whitespace().next() == Some("enrich")
            && line.contains("Author, inspect, and validate semantic annotations")
    }));
    for command in [
        "assertion",
        "relationship",
        "batch-plan",
        "batch-approve",
        "batch-apply",
    ] {
        assert!(
            top_help
                .lines()
                .any(|line| line.split_whitespace().next() == Some(command))
        );
    }

    let family = run(&["enrich", "--help"]);
    assert!(family.status.success());
    assert!(family.stderr.is_empty());
    let family_help = String::from_utf8(family.stdout).unwrap();
    for command in [
        "request",
        "pending",
        "audit",
        "import",
        "upsert",
        "progress",
        "reconciliation",
        "freshness",
    ] {
        assert!(
            family_help.contains(command),
            "enrich help omitted {command}"
        );
    }
    assert!(family_help.contains("direct semantic evidence about observed Elements"));
    assert!(family_help.contains("never creates or accepts planned architecture"));

    let cases: &[(&str, &[&str])] = &[
        (
            "request",
            &[
                "--scaffold",
                "--file",
                "--repo",
                "--pending",
                "--status",
                "--scope",
                "--id",
                "--path-prefix",
                "--language",
                "--kind",
                "--limit",
                "--compact",
                "--source",
                "--excerpt-lines",
                "--max-deps",
                "--max-reverse-deps",
                "--token-budget",
                "--format",
            ],
        ),
        (
            "pending",
            &[
                "--scaffold",
                "--file",
                "--scope",
                "--status",
                "--id",
                "--path-prefix",
                "--language",
                "--kind",
                "--limit",
                "--summary",
                "--jsonl",
            ],
        ),
        ("audit", &["--scaffold", "--file"]),
        (
            "import",
            &[
                "--scaffold",
                "--file",
                "--input",
                "--stdin",
                "--strict",
                "--dry-run",
            ],
        ),
        (
            "upsert",
            &[
                "--scaffold",
                "--file",
                "--input",
                "--stdin",
                "--id",
                "--summary",
                "--layer",
                "--confidence",
                "--notes",
                "--tags",
                "--owners",
                "--responsibilities",
                "--clear-summary",
                "--clear-layer",
                "--clear-confidence",
                "--clear-notes",
                "--clear-tags",
                "--clear-owners",
                "--clear-responsibilities",
                "--strict",
                "--dry-run",
            ],
        ),
        (
            "progress",
            &[
                "--scaffold",
                "--file",
                "--scope",
                "--status",
                "--limit",
                "--compact",
            ],
        ),
        (
            "reconciliation",
            &[
                "--scaffold",
                "--file",
                "--compact",
                "--repository",
                "--branch",
                "--profile",
                "--environment",
                "--changed-id",
            ],
        ),
        (
            "freshness",
            &[
                "--scaffold",
                "--file",
                "--compact",
                "--repository",
                "--branch",
                "--profile",
                "--environment",
                "--changed-id",
                "--assessments",
                "--derived-output",
            ],
        ),
    ];
    for (command, switches) in cases {
        let output = run(&["enrich", command, "--help"]);
        assert!(
            output.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty(), "{command}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains(&format!("Usage: elements-rust enrich {command}")));
        for switch in *switches {
            assert!(help.contains(switch), "{command} help omitted {switch}");
        }
    }
    for (command, unsupported) in [
        (
            "progress",
            &["--repository", "--assessments", "--derived-output"][..],
        ),
        (
            "reconciliation",
            &["--scope", "--status", "--assessments", "--derived-output"][..],
        ),
        ("freshness", &["--scope", "--status", "--limit"][..]),
    ] {
        let help = String::from_utf8(run(&["enrich", command, "--help"]).stdout).unwrap();
        for switch in unsupported {
            assert!(
                !help.contains(switch),
                "{command} help exposed ignored switch {switch}"
            );
        }
    }
    for command in ["request", "pending"] {
        let help = String::from_utf8(run(&["enrich", command, "--help"]).stdout).unwrap();
        assert!(help.contains("possible values:"));
        assert!(help.contains("directory"));
        assert!(help.contains("crate_target"));
    }

    let invalid = run(&["enrich", "unknown"]);
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(
        String::from_utf8(invalid.stderr)
            .unwrap()
            .contains("unrecognized subcommand 'unknown'")
    );

    let invalid_kind = run(&["enrich", "pending", "--kind", "unknown"]);
    assert!(!invalid_kind.status.success());
    assert!(invalid_kind.stdout.is_empty());
    assert!(
        String::from_utf8(invalid_kind.stderr)
            .unwrap()
            .contains("invalid value 'unknown' for '--kind <KIND>'")
    );
}

#[test]
fn failures_never_pollute_stdout() {
    let output = run(&["summary", "--dataset", "/definitely/missing.jsonl"]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let value: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(value["error"]["kind"], "not_found");
}
