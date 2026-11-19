use std::{fs, path::Path, process::Command};

fn run(root: &Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_elr"))
        .current_dir(root)
        .args(arguments)
        .output()
        .expect("run elr")
}

fn write(root: &Path, path: &str, contents: &str) {
    let path = root.join(path);
    fs::create_dir_all(path.parent().expect("file parent")).expect("create directory");
    fs::write(path, contents).expect("write fixture");
}

fn type_id(root: &Path, path: &str) -> String {
    fs::read_to_string(root.join(".elements/elements.scaffold.jsonl"))
        .expect("read scaffold")
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|record| {
            record["kind"] == "class"
                && record["semantic_locator"]["repo_relative_path"] == path
                && record["semantic_locator"]["qualified_name"]
                    .as_str()
                    .is_some_and(|name| name.ends_with(".Receipt"))
        })
        .and_then(|record| record["id"].as_str().map(str::to_owned))
        .unwrap_or_else(|| panic!("no Receipt class identity for {path}"))
}

fn query(root: &Path, id: &str) -> serde_json::Value {
    let output = run(root, &["type-uses", id, "--repo", "."]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse type-uses response")
}

fn registered_fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("temporary repository");
    write(
        root.path(),
        "pyproject.toml",
        "[project]\nname = 'fixture'\nversion = '0.1.0'\n",
    );
    write(root.path(), "app/__init__.py", "");
    write(root.path(), "app/models/__init__.py", "");
    write(
        root.path(),
        "app/models/first.py",
        "class Receipt:\n    pass\n",
    );
    write(
        root.path(),
        "app/models/second.py",
        "class Receipt:\n    pass\n",
    );
    write(
        root.path(),
        "app/service.py",
        "from app.models.first import Receipt as FirstReceipt\nfrom app.models.second import Receipt as SecondReceipt\n\nclass Store:\n    receipt: FirstReceipt\n\ndef forward(value: FirstReceipt) -> FirstReceipt:\n    return value\n\ndef build() -> FirstReceipt:\n    return FirstReceipt()\n\ndef other() -> SecondReceipt:\n    return SecondReceipt()\n\ndef shadow(FirstReceipt):\n    return FirstReceipt()\n\ndef untyped(value):\n    return value\n\ndef local_import():\n    from .models.first import Receipt as LocalReceipt\n    return LocalReceipt()\n\ndef dotted_import():\n    import app.models.first as first_module\n    return first_module.Receipt()\n\ndef rebound():\n    from app.models.first import Receipt as Rebound\n    Rebound = factory\n    return Rebound()\n\ndef duplicate():\n    from app.models.first import Receipt as Same\n    from app.models.second import Receipt as Same\n    return Same()\n\ndef unrelated(obj):\n    return obj.Receipt()\n\ndef local_annotation():\n    value: FirstReceipt\n",
    );

    let initialized = run(
        root.path(),
        &["init", "--project-id", "project:type-uses-python"],
    );
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let scaffolded = run(root.path(), &["scaffold"]);
    assert!(
        scaffolded.status.success(),
        "{}",
        String::from_utf8_lossy(&scaffolded.stderr)
    );

    root
}

#[test]
fn python_type_uses_resolve_exact_classes_and_keep_uncertain_candidates_visible() {
    let root = registered_fixture();
    let first_id = type_id(root.path(), "app/models/first.py");
    let second_id = type_id(root.path(), "app/models/second.py");
    assert_ne!(first_id, second_id);
    let durable_before = [
        ".elements/elements.project.json",
        ".elements/elements.registry.jsonl",
        ".elements/elements.scaffold.jsonl",
        ".elements/elements.observations.jsonl",
    ]
    .map(|path| fs::read(root.path().join(path)).expect("read durable project state"));

    let first = query(root.path(), &first_id);
    let second = query(root.path(), &second_id);
    assert_eq!(first["target_id"], first_id);
    assert_eq!(second["target_id"], second_id);
    assert_eq!(first, query(root.path(), &first_id));

    assert_sites(&first, &second);
    let durable_after = [
        ".elements/elements.project.json",
        ".elements/elements.registry.jsonl",
        ".elements/elements.scaffold.jsonl",
        ".elements/elements.observations.jsonl",
    ]
    .map(|path| fs::read(root.path().join(path)).expect("read durable project state"));
    assert_eq!(durable_before, durable_after);
}

fn assert_sites(first: &serde_json::Value, second: &serde_json::Value) {
    let first_sites = first["groups"]
        .as_array()
        .expect("groups")
        .iter()
        .flat_map(|group| group["sites"].as_array().expect("sites"))
        .collect::<Vec<_>>();
    assert!(first_sites.iter().any(|site| {
        site["role"] == "accepts"
            && site["path"] == "app/service.py"
            && site["line"].as_u64() == Some(7)
    }));
    assert!(first_sites.iter().any(|site| {
        site["role"] == "returns"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with(".forward"))
    }));
    assert!(first_sites.iter().any(|site| {
        site["role"] == "stores"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with(".Store"))
    }));
    assert!(first_sites.iter().any(|site| {
        site["role"] == "constructs"
            && site["syntax"]
                .as_str()
                .is_some_and(|syntax| syntax.starts_with("class_call"))
            && site["owner"] == "app.service.build"
    }));
    assert!(first["unresolved"].as_array().is_some_and(|sites| {
        sites.iter().any(|site| {
            site["written"] == "FirstReceipt"
                && site["confirmed"] == false
                && site["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("shadowed"))
        })
    }));
    for owner in ["app.service.local_import", "app.service.dotted_import"] {
        assert!(
            first_sites
                .iter()
                .any(|site| site["role"] == "constructs" && site["owner"] == owner)
        );
    }
    assert!(first["unresolved"].as_array().is_some_and(|sites| {
        sites.iter().any(|site| {
            site["written"] == "Rebound"
                && site["confirmed"] == false
                && site["owner"]
                    .as_str()
                    .is_some_and(|owner| owner.ends_with(".rebound"))
        })
    }));
    assert!(first["unresolved"].as_array().is_some_and(|sites| {
        sites.iter().any(|site| {
            site["written"] == "Same"
                && site["confirmed"] == false
                && site["owner"]
                    .as_str()
                    .is_some_and(|owner| owner.ends_with(".duplicate"))
        })
    }));
    assert!(
        first_sites
            .iter()
            .all(|site| site["path"] != "app/models/second.py")
    );
    assert!(second["groups"].as_array().is_some_and(|groups| {
        groups
            .iter()
            .flat_map(|group| group["sites"].as_array().unwrap())
            .any(|site| site["role"] == "constructs" && site["owner"] == "app.service.other")
    }));
    assert!(
        first_sites
            .iter()
            .all(|site| site["owner"] != "app.service.untyped")
    );
    assert!(first_sites.iter().all(|site| {
        !(site["role"] == "constructs"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with(".unrelated")))
    }));
    assert!(first_sites.iter().all(|site| {
        !(site["role"] == "stores"
            && site["owner"]
                .as_str()
                .is_some_and(|owner| owner.ends_with(".local_annotation")))
    }));
}
