//! Read-only type-use analysis of source matching the retained scaffold.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use elements_core::{
    ArchitectureModel,
    extraction::ExtractionInput,
    jsonl,
    registry::Registry,
    type_uses::{
        Evidence, LANGUAGES, Language, MAX_LIMIT, Role, RustTarget, Site, SourceFile, TypeAnchor,
    },
};
use elements_schema::{ContentWitness, ElementKind};
use serde_json::{Value, json};

use crate::{ErrorKind, MachineError, scaffold};

/// Find explicit uses of one exact type ID in the scaffold's source selection.
///
/// # Errors
/// Returns an error for an unknown or unsupported anchor, stale inputs, invalid
/// bounds, or unreadable project data.
pub fn query(repo: &Path, id: &str, limit: usize) -> Result<Value, MachineError> {
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(invalid("type-use limit must be between 1 and 1000"));
    }
    let report = jsonl::read_file(repo.join(scaffold::DEFAULT_OUTPUT))
        .map_err(|err| invalid(format!("cannot read scaffold: {err}")))?;
    if let Some(problem) = report.diagnostics.first() {
        return Err(invalid(format!("invalid scaffold: {problem}")));
    }
    let model =
        ArchitectureModel::from_records(report.records).map_err(|e| invalid(e.to_string()))?;
    let target = model.element(id).ok_or_else(|| {
        MachineError::new(
            ErrorKind::NotFound,
            format!("unknown Element ID {id}"),
            true,
        )
    })?;
    let language = LANGUAGES
        .iter()
        .find(|l| l.name == target.language)
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::Unsupported,
                format!("unsupported type-use language for {id}"),
                true,
            )
        })?;
    if !language.kinds.contains(&target.kind) {
        return Err(MachineError::new(
            ErrorKind::Unsupported,
            format!("unsupported type-use anchor {id}"),
            true,
        ));
    }
    let snapshot = scaffold::source_snapshot_from_model(&model)
        .map_err(invalid)?
        .ok_or_else(|| invalid("scaffold has no source witness; refresh the scaffold"))?;
    let languages = snapshot.languages.iter().cloned().collect();
    let inputs = scaffold::source_input_witnesses_for_repository(repo, &languages)
        .map_err(|e| invalid(e.to_string()))?;
    if scaffold::source_snapshot_metadata(&inputs, &languages) != snapshot {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            "stale scaffold; refresh it before querying type uses",
            true,
        ));
    }
    let files = source_files(repo, &model, language.name, &inputs).map_err(invalid)?;
    let registry = fs::File::open(repo.join(scaffold::DEFAULT_REGISTRY))
        .map_err(|e| invalid(format!("cannot read registry: {e}")))?;
    let registry = Registry::load(registry).map_err(|e| invalid(e.to_string()))?;
    let types = anchors(&model, language, &registry, &files).map_err(invalid)?;
    let target = types
        .iter()
        .find(|t| t.id == id)
        .ok_or_else(|| invalid(format!("missing registered type {id}")))?;
    let evidence = (language.analyze)(&files, &types, target);
    Ok(response(
        target,
        language,
        &snapshot.content_witness,
        &files,
        evidence,
        limit,
    ))
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, true)
}

fn source_files(
    repo: &Path,
    model: &ArchitectureModel,
    language: &str,
    inputs: &BTreeMap<String, ContentWitness>,
) -> Result<Vec<SourceFile>, String> {
    let extractors = scaffold::default_extractors();
    let test_paths = BTreeSet::new();
    let mut go_modules = BTreeMap::new();
    let mut manifests = BTreeMap::new();
    if language == "rust" {
        for (path, expected) in inputs.iter().filter(|(path, _)| {
            Path::new(path)
                .file_name()
                .is_some_and(|n| n == "Cargo.toml")
        }) {
            let source = witnessed_source(repo, path, expected)?;
            if let Ok(manifest) = toml::from_str::<toml::Table>(&source) {
                let parent = Path::new(path).parent().unwrap_or(Path::new(""));
                manifests.insert(parent, manifest);
            }
        }
    }
    if language == "go" {
        for (path, expected) in inputs
            .iter()
            .filter(|(path, _)| Path::new(path).file_name().is_some_and(|n| n == "go.mod"))
        {
            let source = witnessed_source(repo, path, expected)?;
            let module = source
                .lines()
                .find_map(|line| {
                    let mut words = line.split_whitespace();
                    (words.next() == Some("module"))
                        .then(|| words.next())
                        .flatten()
                })
                .unwrap_or_default()
                .trim_matches('"')
                .to_owned();
            go_modules.insert(Path::new(path).parent().unwrap_or(Path::new("")), module);
        }
    }
    let mut files = Vec::new();
    for element in model.elements_by_kind(ElementKind::File) {
        if element.language != language {
            continue;
        }
        let path = &element
            .semantic_locator
            .as_ref()
            .ok_or("missing file locator")?
            .repo_relative_path;
        let expected = inputs
            .get(path)
            .ok_or_else(|| format!("file outside witnessed source: {path}"))?;
        let source = witnessed_source(repo, path, expected)?;
        let facts = extractors
            .dispatch(ExtractionInput {
                repo_root: repo,
                relative_path: Path::new(path),
                content: source.as_bytes(),
                test_paths: Some(&test_paths),
            })
            .map_err(|e| e.to_string())?
            .facts;
        let rust_module = (language == "rust")
            .then(|| {
                model
                    .presentation_parents(&element.common.id)
                    .into_iter()
                    .filter(|c| {
                        c.containment_type == Some(elements_schema::ContainmentType::ModuleFile)
                    })
                    .filter_map(|c| model.element(&c.parent)?.semantic_locator.as_ref())
                    .min_by_key(|locator| locator.module_path.len())
            })
            .flatten();
        let module = if let Some(locator) = rust_module {
            locator.module_path.clone()
        } else if language == "go" {
            go_package_import_path(Path::new(path), &go_modules)
        } else {
            facts.module_name.unwrap_or_default()
        };
        files.push(SourceFile {
            path: path.clone(),
            source,
            module,
            rust_target: rust_module.map(|locator| RustTarget {
                directory: locator.package_path.clone(),
                kind: locator.target_kind.clone(),
                name: locator.target_name.clone(),
            }),
            package: facts.package_name.unwrap_or_default(),
            extern_crates: extern_crates(Path::new(path), &manifests),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn go_package_import_path(path: &Path, modules: &BTreeMap<&Path, String>) -> String {
    let dir = path.parent().unwrap_or(Path::new(""));
    for root in dir.ancestors() {
        if let Some(name) = modules.get(root) {
            let suffix = dir.strip_prefix(root).expect("ancestor is a prefix");
            if name.is_empty() || suffix.as_os_str().is_empty() {
                return name.clone();
            }
            return format!("{name}/{}", suffix.to_string_lossy().replace('\\', "/"));
        }
    }
    String::new()
}

/// Only explicit local library dependencies witness the mapping between an
/// extern name and a declaration in this repository.
fn extern_crates(
    path: &Path,
    manifests: &BTreeMap<&Path, toml::Table>,
) -> BTreeMap<String, String> {
    let mut result = BTreeMap::new();
    let Some((root, deps)) = path
        .ancestors()
        .find_map(|p| manifests.get(p).map(|m| (p, m)))
        .and_then(|(p, m)| Some((p, m.get("dependencies")?.as_table()?)))
    else {
        return result;
    };
    for (key, spec) in deps {
        let Some(relative) = spec.get("path").and_then(toml::Value::as_str) else {
            continue;
        };
        let mut dest = root.to_owned();
        let valid = Path::new(relative).components().all(|part| match part {
            std::path::Component::Normal(s) => {
                dest.push(s);
                true
            }
            std::path::Component::ParentDir => dest.pop(),
            std::path::Component::CurDir => true,
            _ => false,
        });
        if !valid {
            continue;
        }
        let Some(manifest) = manifests.get(dest.as_path()) else {
            continue;
        };
        let Some(package) = manifest
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        else {
            continue;
        };
        if spec
            .get("package")
            .and_then(toml::Value::as_str)
            .unwrap_or(key)
            != package
        {
            continue;
        }
        let name = if key == package {
            manifest
                .get("lib")
                .and_then(|l| l.get("name"))
                .and_then(toml::Value::as_str)
                .unwrap_or(key)
        } else {
            key
        };
        result.insert(
            name.replace('-', "_"),
            dest.to_string_lossy().replace('\\', "/"),
        );
    }
    result
}

fn witnessed_source(repo: &Path, path: &str, expected: &ContentWitness) -> Result<String, String> {
    let bytes = fs::read(repo.join(path)).map_err(|e| format!("{path}: {e}"))?;
    if &scaffold::witness_bytes(b"elements.source-input/1\0", &bytes) != expected {
        return Err(format!("source changed during type-use query: {path}"));
    }
    String::from_utf8(bytes).map_err(|e| format!("{path}: {e}"))
}

fn anchors(
    model: &ArchitectureModel,
    language: &Language,
    registry: &Registry,
    files: &[SourceFile],
) -> Result<Vec<TypeAnchor>, String> {
    let by_path: BTreeMap<_, _> = files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut anchors = Vec::new();
    for element in model
        .elements()
        .filter(|e| e.language == language.name && language.kinds.contains(&e.kind))
    {
        let id = &element.common.id;
        let entry = registry
            .get(id)
            .ok_or_else(|| format!("missing registered type {id}"))?;
        let locator = element
            .semantic_locator
            .as_ref()
            .ok_or("missing type locator")?;
        let registered = &entry.current_locator;
        if registered.kind != Some(entry.kind)
            || !(matches!(
                (entry.kind, element.kind),
                (elements_core::registry::Kind::Type, ElementKind::Type)
                    | (
                        elements_core::registry::Kind::Interface,
                        ElementKind::Interface
                    )
                    | (elements_core::registry::Kind::Class, ElementKind::Class)
            ))
            || registered.repo_relative_path != locator.repo_relative_path
            || registered.qualified_name != locator.qualified_name
            || registered.language != element.language
            || registered.package_path != locator.package_path
        {
            return Err(format!("registry and scaffold disagree for {id}"));
        }
        let file = by_path
            .get(locator.repo_relative_path.as_str())
            .ok_or("type has no witnessed source file")?;
        anchors.push(TypeAnchor {
            id: id.clone(),
            name: element.name.clone(),
            path: file.path.clone(),
            qualified_name: locator.qualified_name.clone(),
            package: file.package.clone(),
            module: file.module.clone(),
        });
    }
    Ok(anchors)
}

fn response(
    target: &TypeAnchor,
    language: &Language,
    witness: &ContentWitness,
    files: &[SourceFile],
    mut evidence: Evidence,
    limit: usize,
) -> Value {
    evidence.sites.sort();
    evidence.sites.dedup();
    evidence.limits.sort();
    evidence.limits.dedup();
    let omitted_limits = evidence.limits.len().saturating_sub(limit);
    evidence.limits.truncate(limit);
    let total_sites = evidence.sites.len();
    let packages: BTreeMap<_, _> = files
        .iter()
        .map(|f| {
            let package = if language.name == "go" && !f.module.is_empty() {
                f.module.as_str()
            } else {
                f.package.as_str()
            };
            (f.path.as_str(), package)
        })
        .collect();
    let mut groups: BTreeMap<(&str, Role), Vec<Site>> = BTreeMap::new();
    let mut unresolved = Vec::new();
    for site in evidence.sites.into_iter().take(limit) {
        if site.confirmed {
            groups
                .entry((
                    packages
                        .get(site.path.as_str())
                        .copied()
                        .unwrap_or_default(),
                    site.role,
                ))
                .or_default()
                .push(site);
        } else {
            unresolved.push(site);
        }
    }
    let groups: Vec<_> = groups
        .into_iter()
        .map(|((package, role), sites)| json!({ "package": package, "role": role, "sites": sites }))
        .collect();
    json!({ "schema_version":"elements.type-uses/1.0", "target_id":target.id, "language":language.name, "coverage":language.coverage,
        "source_witness":witness, "groups":groups, "unresolved":unresolved, "limits":evidence.limits, "omitted_limits":omitted_limits,
        "total_sites":total_sites, "truncated":total_sites > limit })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_bounds_confirmed_and_unresolved_sites_together() {
        let files = [SourceFile {
            path: "schema.py".into(),
            package: "billing".into(),
            ..SourceFile::default()
        }];
        let make_site = |line, confirmed| Site {
            path: files[0].path.clone(),
            line,
            column: 1,
            owner: "load".into(),
            role: Role::Constructs,
            syntax: "class_call".into(),
            written: "Receipt".into(),
            confirmed,
            reason: (!confirmed).then(|| "shadowed".into()),
        };
        let result = response(
            &TypeAnchor::default(),
            LANGUAGES
                .iter()
                .find(|language| language.name == "python")
                .unwrap(),
            &scaffold::witness_bytes(b"test", b"source"),
            &files,
            Evidence {
                sites: vec![
                    make_site(7, true),
                    make_site(4, false),
                    make_site(5, true),
                    make_site(5, true),
                ],
                limits: vec![],
            },
            2,
        );
        assert_eq!(result["total_sites"], 3);
        assert_eq!(result["truncated"], true);
        assert_eq!(result["unresolved"][0]["line"], 4);
        assert_eq!(result["groups"][0]["package"], "billing");
        assert_eq!(result["groups"][0]["sites"], json!([make_site(5, true)]));
    }
}
