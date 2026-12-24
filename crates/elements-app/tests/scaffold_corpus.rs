use elements_app::DatasetContext;
use elements_app::robot_read::{RobotFilter, summary};
use elements_app::scaffold::{
    ScaffoldOptions, default_extractors, generate, reconciliation_snapshot_for_repository,
    write_semantic_artifact,
};
use elements_core::{ArchitectureModel, SemanticGraph, registry::Registry};
use elements_schema::{Record, V6Record, decode_v6_record, validate_v6_records};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    process::Command,
};

fn write(root: &std::path::Path, path: &str, body: &str) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

#[test]
fn web_corpus_links_pages_endpoints_assets_and_package_commands() {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/web");
    let mut ids = Registry::new();
    let options = ScaffoldOptions::default();
    let extractors = default_extractors();
    let first = generate(&repo, &options, &extractors, &mut ids).unwrap();
    let second = generate(&repo, &options, &extractors, &mut ids).unwrap();
    assert_eq!(first.to_jsonl().unwrap(), second.to_jsonl().unwrap());
    let files: BTreeMap<_, _> = first
        .records
        .iter()
        .filter_map(|record| match record {
            Record::Element(element) if element.kind == elements_schema::ElementKind::File => {
                Some((element.common.source.as_ref()?.file.as_str(), element))
            }
            _ => None,
        })
        .collect();
    for path in [
        "dist/bundle.js",
        "node_modules/pkg/index.js",
        "src/pages/index.html",
    ] {
        assert!(!files.contains_key(path));
    }
    assert!(files.contains_key("src/controls/sample.py"));
    assert!(files.contains_key("tests/fixtures/topic-map.synthetic.json"));
    assert!(!files["src/pages/malformed.ts"].warnings.is_empty());
    let page = "src/pages/findings/[slug].astro";
    let layout = "src/layouts/FindingLayout.astro";
    let endpoint = "src/pages/feed.xml.ts";
    assert!(
        files[page]
            .tags
            .iter()
            .any(|tag| tag == "route:/findings/[slug]")
    );
    assert!(
        files[endpoint]
            .tags
            .iter()
            .any(|tag| tag == "route:/feed.xml")
    );
    for (from, to, binding) in [
        (page, layout, "component:FindingLayout"),
        (layout, "src/styles/site.css", "style:import"),
        (layout, "src/scripts/client.ts", "script:client"),
        (page, "src/lib/home.ts", "value:loadHome"),
        (
            "src/lib/home.ts",
            "src/lib/content.mjs",
            "value:loadContent",
        ),
        (endpoint, "src/content.config.ts", "collection:findings"),
        (
            "src/content.config.ts",
            "src/lib/content.mjs",
            "value:createFindingsLoader",
        ),
        ("tests/pages.test.mjs", "src/lib/home.ts", "value:loadHome"),
        ("package.json", "scripts/check.mjs", "script:check"),
    ] {
        assert!(first.records.iter().any(|record| matches!(record,
            Record::Dependency(d) if d.source == files[from].common.id && d.target == files[to].common.id
                && d.extensions["web_import_kind"]["bindings"].as_array().unwrap().iter().any(|v| v == binding)
        )), "missing {from} -> {to} ({binding})");
    }
}

#[test]
fn mixed_language_corpus_is_valid_stable_and_conservative() {
    let repo = tempfile::tempdir().unwrap();
    write(repo.path(), "go.mod", "module example.test/mixed\n");
    write(
        repo.path(),
        "main.go",
        "package main\nimport _ \"example.test/mixed/lib\"\nfunc main(){}\n",
    );
    write(
        repo.path(),
        "lib/lib.go",
        "package lib\nfunc Value() int { return 1 }\n",
    );
    write(repo.path(), "pkg/__init__.py", "");
    write(
        repo.path(),
        "pkg/app.py",
        "from . import util\ndef run(x): return util.value\n",
    );
    write(repo.path(), "pkg/util.py", "value = 1\n");
    write(
        repo.path(),
        "Cargo.toml",
        "[package]\nname='mixed'\nversion='0.1.0'\n",
    );
    write(
        repo.path(),
        "src/lib.rs",
        "use crate::missing;\npub fn broken( {\n",
    );
    let options = ScaffoldOptions {
        languages: BTreeSet::from(["go".into(), "python".into(), "rust".into()]),
    };
    let mut ids = Registry::new();
    let first = generate(repo.path(), &options, &default_extractors(), &mut ids).unwrap();
    let bytes = first.to_jsonl().unwrap();
    let second = generate(repo.path(), &options, &default_extractors(), &mut ids).unwrap();
    assert_eq!(
        bytes,
        second.to_jsonl().unwrap(),
        "unchanged extraction must be byte stable"
    );
    assert!(
        !first.warnings.is_empty(),
        "broken and unresolved input stays visible"
    );
    let records = bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|line| serde_json::from_slice::<Record>(line).unwrap())
        .collect::<Vec<_>>();
    let packages = records
        .iter()
        .filter(|r| matches!(r,Record::Element(e) if e.kind==elements_schema::ElementKind::Package))
        .count();
    let dependencies = records
        .iter()
        .filter(|r| matches!(r, Record::Dependency(_)))
        .count();
    assert!(
        packages >= 4,
        "mixed scaffold must preserve language package boundaries"
    );
    assert!(
        dependencies >= 2,
        "resolved Go and Python imports must become dependency edges"
    );
    for line in bytes.split(|byte| *byte == b'\n').filter(|line| {
        !line.is_empty()
            && serde_json::from_slice::<serde_json::Value>(line)
                .is_ok_and(|value| value["record_type"] == "dependency")
    }) {
        let line = std::str::from_utf8(line).unwrap();
        assert_eq!(
            line.matches("\"source\":").count(),
            1,
            "dependency JSON must contain exactly one source key: {line}"
        );
        let value: serde_json::Value = serde_json::from_str(line).unwrap();
        assert!(
            value["source"].is_string(),
            "dependency source must be an element ID string: {line}"
        );
    }
    ArchitectureModel::from_records(records)
        .expect("scaffold has valid CCSM and no dangling references");
}

#[test]
#[allow(clippy::too_many_lines)]
fn fixture_artifacts_are_stable_structural_and_conservative() {
    let repo = tempfile::tempdir().unwrap();
    write(
        repo.path(),
        "Cargo.toml",
        "[package]\nname='fixture-corpus'\nversion='0.1.0'\n",
    );
    write(repo.path(), "src/lib.rs", "pub fn load() {}\n");
    write(repo.path(), "testdata/cases/input.json", "{\"value\":1}\n");
    write(
        repo.path(),
        "testdata/golden/output.golden",
        "expected output\n",
    );
    write(repo.path(), "fixtures/config.yaml", "enabled: true\n");
    write(repo.path(), "config/unrelated.json", "{}\n");
    write(repo.path(), "testdata/readme.md", "documentation\n");
    write(repo.path(), "testdata/generated/result.json", "{}\n");
    write(repo.path(), "testdata/case_generated.json", "{}\n");
    write(repo.path(), "target/testdata/build.json", "{}\n");
    write(repo.path(), ".elements/testdata/provider.json", "{}\n");

    let mut identities = Registry::new();
    let first = generate(
        repo.path(),
        &ScaffoldOptions {
            languages: BTreeSet::from(["rust".into()]),
        },
        &default_extractors(),
        &mut identities,
    )
    .expect("fixture scaffold");
    let first_bytes = first.to_jsonl().expect("serialize fixture scaffold");
    let second = generate(
        repo.path(),
        &ScaffoldOptions {
            languages: BTreeSet::from(["rust".into()]),
        },
        &default_extractors(),
        &mut identities,
    )
    .expect("regenerate fixture scaffold");
    assert_eq!(
        first_bytes,
        second.to_jsonl().expect("serialize fixture scaffold"),
        "fixture identity and output must be byte stable"
    );

    let records = first.records;
    let fixture_files = records
        .iter()
        .filter_map(|record| match record {
            Record::Element(element)
                if element.kind == elements_schema::ElementKind::File
                    && element.language == "fixture" =>
            {
                Some(element.as_ref())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let fixture_paths = fixture_files
        .iter()
        .filter_map(|element| {
            element
                .semantic_locator
                .as_ref()
                .map(|locator| locator.repo_relative_path.as_str())
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        fixture_paths,
        BTreeSet::from([
            "fixtures/config.yaml",
            "testdata/cases/input.json",
            "testdata/golden/output.golden",
        ])
    );
    assert!(fixture_files.iter().all(|element| {
        element.tags == ["test", "fixture"]
            && element.top_level_symbols.is_empty()
            && element.functions.is_empty()
            && element.classes.is_empty()
            && element.child_count == 0
    }));
    let fixture_ids = fixture_files
        .iter()
        .map(|element| element.common.id.as_str())
        .collect::<BTreeSet<_>>();
    assert!(fixture_ids.iter().all(|fixture_id| {
        records.iter().any(|record| {
            matches!(
                record,
                Record::Containment(containment)
                    if containment.child == *fixture_id && containment.is_primary
            )
        })
    }));
    assert!(
        records.iter().any(|record| matches!(
            record,
            Record::Element(element)
                if element.kind == elements_schema::ElementKind::File
                    && element.language == "rust"
                    && element.name == "lib.rs"
        )),
        "fixture discovery must not displace source extraction"
    );
    ArchitectureModel::from_records(records)
        .expect("fixture scaffold has valid CCSM and no dangling containment");
}

#[test]
fn normalized_differential_documents_only_identity_and_provenance_deviations() {
    let repo = tempfile::tempdir().unwrap();
    write(repo.path(), "go.mod", "module example.test/diff\n");
    write(
        repo.path(),
        "cmd/main.go",
        "package main\nimport _ \"example.test/diff/lib\"\nfunc main(){}\n",
    );
    write(
        repo.path(),
        "lib/lib.go",
        "package lib\nfunc Value() int{return 1}\n",
    );
    write(repo.path(), "py/__init__.py", "");
    write(
        repo.path(),
        "py/app.py",
        "from . import util\ndef run(): return util.value\n",
    );
    write(repo.path(), "py/util.py", "value=1\n");
    let mut registry = Registry::new();
    let rust = generate(
        repo.path(),
        &ScaffoldOptions {
            languages: BTreeSet::from(["go".into(), "python".into()]),
        },
        &default_extractors(),
        &mut registry,
    )
    .unwrap()
    .to_jsonl()
    .unwrap();
    let go_repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../elements-viewer");
    if !go_repo.join("go.mod").is_file() {
        eprintln!("skipping sibling Go differential: {}", go_repo.display());
        return;
    }
    let go_out = repo.path().join("go-scaffold.jsonl");
    let status = Command::new("go")
        .current_dir(&go_repo)
        .args([
            "run",
            "-tags",
            "legacy",
            "./cmd/elv",
            "scaffold",
            "--repo",
            repo.path().to_str().unwrap(),
            "--out",
            go_out.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success(), "Go reference scaffold failed");
    let go = fs::read(go_out).unwrap();
    let (rust_nodes, rust_edges) = semantic_projection(&rust);
    let (go_nodes, go_edges) = semantic_projection(&go);
    assert_eq!(
        rust_nodes, go_nodes,
        "file/package path+language facts differ; opaque IDs, provenance, declarations, confidence and serializer shape are explicit deviations"
    );
    assert_eq!(
        rust_edges, go_edges,
        "resolved file import edges differ after ID-to-path normalization"
    );
}

type SemanticNodes = BTreeSet<(String, String, String)>;
type SemanticEdges = BTreeSet<(String, String)>;
fn semantic_projection(bytes: &[u8]) -> (SemanticNodes, SemanticEdges) {
    let values = bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice::<serde_json::Value>(l).unwrap())
        .collect::<Vec<_>>();
    let mut ids = BTreeMap::new();
    let mut nodes = BTreeSet::new();
    for v in &values {
        if v["record_type"] != "element" {
            continue;
        }
        let kind = v["kind"].as_str().unwrap_or("");
        if !matches!(kind, "file" | "package") {
            continue;
        }
        let locator = &v["semantic_locator"];
        let path = locator["repo_relative_path"]
            .as_str()
            .filter(|p| !p.is_empty())
            .or_else(|| locator["package_path"].as_str())
            .unwrap_or("")
            .to_owned();
        let language = v["language"].as_str().unwrap_or("").to_owned();
        if let Some(id) = v["id"].as_str() {
            ids.insert(id.to_owned(), (path.clone(), kind.to_owned()));
        }
        nodes.insert((kind.into(), path, language));
    }
    let edges = values
        .iter()
        .filter(|v| v["record_type"] == "dependency")
        // The legacy Go control has one collapsed Python from-import edge.
        // Compare its structural target with Rust's import/symbol plane;
        // runtime facade loading and explicit re-exports are new evidence.
        .filter(|v| matches!(v["kind"].as_str(), Some("import" | "symbol_import")))
        .filter_map(|v| {
            Some((
                ids.get(v["source"].as_str()?)?.clone(),
                ids.get(v["target"].as_str()?)?.clone(),
            ))
        })
        .filter_map(|((source, source_kind), (target, target_kind))| {
            (source_kind == "file" && target_kind == "file").then_some((source, target))
        })
        .collect();
    (nodes, edges)
}

#[test]
fn selfhost_scaffold_is_structural_loadable_and_robot_consumable() {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let mut identities = Registry::new();
    let output = generate(
        &repo,
        &ScaffoldOptions::default(),
        &default_extractors(),
        &mut identities,
    )
    .expect("selfhost extraction");
    let records = &output.records;
    let count = |kind| {
        records
            .iter()
            .filter(|record| matches!(record, Record::Element(element) if element.kind == kind))
            .count()
    };
    assert!(
        count(elements_schema::ElementKind::Package) > 0,
        "selfhost must contain packages"
    );
    assert!(
        count(elements_schema::ElementKind::CrateTarget) > 0,
        "selfhost must contain Cargo targets"
    );
    assert!(
        count(elements_schema::ElementKind::Module) > 0,
        "selfhost must contain logical Rust modules"
    );
    assert!(
        records
            .iter()
            .any(|record| matches!(record, Record::Dependency(_))),
        "selfhost must contain resolved dependency edges"
    );

    let methods = records
        .iter()
        .filter_map(|record| match record {
            Record::Element(element) if element.kind == elements_schema::ElementKind::Method => {
                element.semantic_locator.as_ref()
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert!(
        !methods.is_empty(),
        "selfhost must preserve method declarations"
    );
    assert!(
        methods.iter().all(
            |locator| locator.qualified_name.contains('.') && !locator.receiver_type.is_empty()
        ),
        "method identities must be Receiver.method qualified"
    );

    let artifact_dir = tempfile::tempdir().unwrap();
    let artifact = artifact_dir.path().join("selfhost.jsonl");
    fs::write(&artifact, output.to_jsonl().unwrap()).unwrap();
    let context = DatasetContext::load_with_repository(Some(&artifact), &repo, Some(&repo))
        .expect("reload generated selfhost scaffold");
    let response = summary(&context, &RobotFilter::default());
    assert!(response.total_nodes > count(elements_schema::ElementKind::File));
    assert!(response.total_edges > 0);
    assert!(!response.packages.is_empty());
}

#[test]
#[allow(clippy::too_many_lines)]
fn semantic_scaffold_round_trips_real_extractors_with_honest_coverage() {
    let repo = tempfile::tempdir().unwrap();
    write(repo.path(), "go.mod", "module example.test/semantic\n");
    write(repo.path(), "main.go", "package main\nfunc main() {\n}\n");
    write(
        repo.path(),
        "py/app.py",
        "class Service:\n    def run(self):\n        return 1\n",
    );
    write(
        repo.path(),
        "Cargo.toml",
        "[package]\nname='semantic'\nversion='0.1.0'\n",
    );
    write(repo.path(), "src/lib.rs", "pub fn load() {}\n");
    let options = ScaffoldOptions {
        languages: BTreeSet::from(["go".into(), "python".into(), "rust".into()]),
    };
    let mut registry = Registry::new();
    let first = generate(repo.path(), &options, &default_extractors(), &mut registry).unwrap();
    let bytes = first.to_semantic_jsonl().unwrap();
    let artifact = repo.path().join(".elements/test-semantic-scaffold.jsonl");
    write_semantic_artifact(&first, &artifact).unwrap();
    assert_eq!(fs::read(&artifact).unwrap(), bytes);
    let decoded = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .map(decode_v6_record)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(!validate_v6_records(&decoded).has_errors());
    assert_eq!(
        decoded
            .iter()
            .filter(|record| matches!(record, V6Record::LensDefinition(_)))
            .count(),
        8
    );
    assert_eq!(
        decoded
            .iter()
            .filter(|record| matches!(record, V6Record::RelationshipType(_)))
            .count(),
        elements_schema::CORE_RELATIONSHIP_TYPES.len() + 1
    );

    let observed = decoded
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(value) => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        reconciliation_snapshot_for_repository(repo.path(), &options.languages).unwrap(),
        observed[0].snapshot,
        "bare reconciliation must witness the exact scaffold extractor snapshot"
    );
    assert!(
        observed
            .iter()
            .all(|element| element.semantic_locator.is_some())
    );
    for name in ["main", "Service", "run"] {
        let element = observed
            .iter()
            .find(|element| element.name.as_deref() == Some(name))
            .unwrap();
        assert!(
            element.source_fragments.iter().any(|fragment| {
                fragment.line_start.is_some()
                    && fragment.line_end.is_some()
                    && fragment.input_witness.as_str().starts_with("sha256:")
            }),
            "{name} must retain witnessed source span evidence"
        );
    }

    let definitions = decoded
        .iter()
        .filter_map(|record| match record {
            V6Record::RelationshipType(value) => Some((value.relationship_type_id.as_str(), value)),
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let element_kinds = observed
        .iter()
        .map(|element| (element.id.as_str(), element.element_kind.as_str()))
        .collect::<BTreeMap<_, _>>();
    for relationship in decoded.iter().filter_map(|record| match record {
        V6Record::ObservedRelationship(value) => Some(value),
        _ => None,
    }) {
        let definition = definitions[relationship.relationship_type_id.as_str()];
        assert!(definition
            .valid_source_kinds
            .iter()
            .any(|kind| kind.as_str() == element_kinds[relationship.source_element_id.as_str()]));
        assert!(definition
            .valid_target_kinds
            .iter()
            .any(|kind| kind.as_str() == element_kinds[relationship.target_element_id.as_str()]));
    }
    let coverage = decoded
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservationCoverage(value) => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        coverage.len(),
        elements_schema::CORE_RELATIONSHIP_TYPES.len()
    );
    assert!(coverage.iter().any(|coverage| {
        coverage.relationship_type_id.as_ref().is_some_and(|id| {
            id.as_str() == "elements.core/instantiates"
                && coverage.state == elements_schema::CoverageState::NotObserved
        })
    }));
    assert!(
        SemanticGraph::from_records(&decoded)
            .diagnostics()
            .is_empty()
    );

    let mut registry_bytes = Vec::new();
    registry.save(&mut registry_bytes).unwrap();
    let mut restored = Registry::load(&registry_bytes[..]).unwrap();
    let second = generate(repo.path(), &options, &default_extractors(), &mut restored).unwrap();
    assert_eq!(bytes, second.to_semantic_jsonl().unwrap());
    assert_eq!(first.to_jsonl().unwrap(), second.to_jsonl().unwrap());
}
