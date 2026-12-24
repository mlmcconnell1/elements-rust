//! Repository-relative resolution for explicit web module references.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

use elements_core::extraction::{ExtractionResult, FileFacts};
use elements_schema::{Dependency, DependencyKind, RecordType};

const EXTENSIONS: &[&str] = &["mjs", "js", "cjs", "ts", "astro"];

type Configs = BTreeMap<PathBuf, serde_json::Value>;

pub(super) fn resolve_local_imports(configs: &Configs, extracted: &mut [ExtractionResult]) {
    let collections = extracted
        .iter()
        .filter(|r| r.facts.path == "src/content.config.ts")
        .flat_map(|r| &r.facts.symbols)
        .filter_map(|s| {
            s.qualified_name
                .strip_prefix("collections.")
                .map(str::to_owned)
        })
        .collect::<BTreeSet<_>>();
    let files = extracted
        .iter()
        .map(|result| result.facts.path.clone())
        .collect::<std::collections::BTreeSet<_>>();
    for result in extracted {
        if !is_web_language(&result.facts.language) {
            continue;
        }
        for import in &mut result.facts.imports {
            if import.imported_name.as_deref() == Some("style:read") {
                // A URL names a file exactly. Module extensions, aliases and
                // directory indexes would invent targets for missing assets.
                import.resolved_path =
                    local_path(&result.facts.path, &import.raw).filter(|path| files.contains(path));
                continue;
            }
            if import.raw == "astro:content" {
                if import
                    .imported_name
                    .as_deref()
                    .and_then(|name| name.strip_prefix("collection:"))
                    .is_some_and(|name| collections.contains(name))
                {
                    import.resolved_path = Some("src/content.config.ts".into());
                }
                continue;
            }
            if !import.raw.starts_with('.') {
                if matches!(
                    result.facts.language.as_str(),
                    "typescript" | "javascript" | "astro"
                ) {
                    import.resolved_path =
                        resolve_alias(configs, &result.facts.path, &import.raw, &files);
                }
                continue;
            }
            let Some(target) = resolve_path(
                &result.facts.path,
                &import.raw,
                &files,
                result.facts.language == "web-config",
            ) else {
                continue;
            };
            import.resolved_path = Some(target);
        }
    }
}

pub(super) fn file_tags(facts: &FileFacts) -> Vec<String> {
    let mut tags = Vec::new();
    if facts.is_test {
        tags.push("test".into());
    }
    if let Some(route) = facts
        .module_name
        .as_ref()
        .filter(|s| s.starts_with("route:"))
    {
        tags.push(route.clone());
        tags.push(
            if facts.language == "astro" {
                "page"
            } else {
                "endpoint"
            }
            .into(),
        );
    }
    let role = match facts.path.as_str() {
        "package.json" => Some("manifest"),
        "tsconfig.json" | "astro.config.mjs" | "src/content.config.ts" => Some("config"),
        path if path.starts_with("src/components/") && facts.language == "astro" => {
            Some("component")
        }
        path if path.starts_with("src/layouts/") && facts.language == "astro" => Some("layout"),
        path if path.starts_with("src/scripts/") => Some("browser_script"),
        path if path.starts_with("scripts/") => Some("tooling"),
        path if path.starts_with("concepts/") => Some("concept"),
        _ => None,
    };
    if let Some(role) = role {
        tags.push(role.into());
    }
    if facts.path == "package.json" {
        if let Some(name) = &facts.package_name {
            tags.push(format!("package:{name}"));
        }
        if let Some(mode) = &facts.module_name {
            tags.push(format!("module:{mode}"));
        }
    }
    tags
}

// Only use the nearest selected config. Never evaluate extends or load files
// outside the witnessed set, even for inherited or ambiguous mappings.
fn resolve_alias(
    configs: &Configs,
    source: &str,
    raw: &str,
    files: &BTreeSet<String>,
) -> Option<String> {
    if configs.is_empty() || raw.contains(':') || raw.starts_with('/') {
        return None;
    }
    let (path, config) = Path::new(source)
        .parent()?
        .ancestors()
        .find_map(|dir| configs.get_key_value(&dir.join("tsconfig.json")))?;
    let options = config.get("compilerOptions")?;
    let paths = options.get("paths")?.as_object()?;
    let base = options
        .get("baseUrl")
        .map_or(Some("."), serde_json::Value::as_str)?;
    let mut matches = paths.iter().filter_map(|(pattern, targets)| {
        let capture = if let Some((prefix, suffix)) = pattern.split_once('*') {
            raw.strip_prefix(prefix)?.strip_suffix(suffix)?
        } else if raw == pattern {
            ""
        } else {
            return None;
        };
        Some((capture, targets))
    });
    let (capture, targets) = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    let [target] = targets.as_array()?.as_slice() else {
        return None;
    };
    let target = target.as_str()?.replace('*', capture);
    if target.starts_with('/') {
        return None;
    }
    resolve_path(path.to_str()?, &format!("{base}/{target}"), files, false)
}

pub(super) fn is_web_language(language: &str) -> bool {
    matches!(
        language,
        "javascript" | "typescript" | "astro" | "css" | "web-config"
    )
}

pub(super) fn project_dependencies(
    result: &ExtractionResult,
    source: &str,
    file_ids: &BTreeMap<String, String>,
    dependency_ids: &mut BTreeSet<String>,
    records: &mut Vec<elements_schema::Record>,
) {
    let mut grouped = BTreeMap::<(String, bool), (BTreeSet<String>, bool, f64)>::new();
    for import in &result.facts.imports {
        let Some(target_path) = import.resolved_path.as_ref() else {
            continue;
        };
        let Some(target) = file_ids.get(target_path) else {
            continue;
        };
        let type_only = import
            .imported_name
            .as_deref()
            .is_some_and(|name| name.starts_with("type:"));
        let (bindings, re_export, confidence) =
            grouped.entry((target.clone(), type_only)).or_default();
        if let Some(binding) = import.imported_name.as_deref() {
            bindings.insert(binding.to_owned());
        }
        *re_export |= import.is_reexport;
        *confidence = confidence.max(import.confidence.get());
    }
    for ((target, type_only), (bindings, re_export, confidence)) in grouped {
        let kind = if type_only {
            DependencyKind::TypeReference
        } else {
            DependencyKind::Import
        };
        let kind_name = if type_only {
            "type_reference"
        } else {
            "import"
        };
        let dependency_id = format!("dependency:{source}:{target}:{kind_name}");
        if !dependency_ids.insert(dependency_id.clone()) {
            continue;
        }
        let mut extensions = BTreeMap::from([(
            "web_import_kind".into(),
            serde_json::json!({"bindings": bindings, "type_only": type_only, "re_export": re_export}),
        )]);
        if bindings.contains("style:read") {
            extensions.insert(
                "relationship_reference".into(),
                serde_json::json!({"tag": "resource_read", "value": "stylesheet"}),
            );
        }
        records.push(elements_schema::Record::Dependency(Dependency {
            common: super::dependency_common(RecordType::Dependency, dependency_id, confidence),
            source: source.to_owned(),
            target,
            kind,
            direction: "outbound".into(),
            optional: false,
            extensions,
        }));
    }
}

fn local_path(source: &str, raw: &str) -> Option<String> {
    if raw.contains('\\') {
        return None;
    }
    let parent = Path::new(source).parent()?;
    let mut base = parent.to_path_buf();
    for component in Path::new(raw).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(value) => base.push(value),
            Component::ParentDir => {
                if !base.pop() {
                    return None;
                }
            }
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(base.to_string_lossy().replace('\\', "/"))
}

fn resolve_path(
    source: &str,
    raw: &str,
    files: &BTreeSet<String>,
    allow_python: bool,
) -> Option<String> {
    let base = local_path(source, raw)?;
    let mut candidates = vec![base.clone()];
    if !files.contains(&base) {
        candidates.extend(
            EXTENSIONS
                .iter()
                .map(|extension| format!("{base}.{extension}")),
        );
        if allow_python {
            candidates.push(format!("{base}.py"));
        }
        candidates.extend(
            EXTENSIONS
                .iter()
                .map(|extension| format!("{base}/index.{extension}")),
        );
        if allow_python {
            candidates.push(format!("{base}/__init__.py"));
        }
    }
    let matches = candidates
        .into_iter()
        .filter(|candidate| files.contains(candidate))
        .collect::<Vec<_>>();
    (matches.len() == 1).then(|| matches[0].clone())
}

#[cfg(test)]
mod tests {
    use super::resolve_path;
    use std::collections::BTreeSet;

    #[test]
    fn alias_needs_a_unique_selected_target() {
        let configs = super::Configs::from([(
            "tsconfig.json".into(),
            serde_json::json!({
                "compilerOptions":{"paths":{"@/*":["src/*"], "bad/*":["../*"]}}
            }),
        )]);
        let files = BTreeSet::from(["src/a.ts".into()]);
        let resolve = |raw| super::resolve_alias(&configs, "src/b.ts", raw, &files);
        assert_eq!(resolve("@/a").as_deref(), Some("src/a.ts"));
        assert_eq!(resolve("bad/a"), None);
        assert_eq!(resolve("astro:content"), None);
    }

    #[test]
    fn resolves_explicit_extensions_extensionless_and_index_without_guessing() {
        let files = BTreeSet::from([
            "scripts/source-mode.mjs".into(),
            "src/publication-schema.ts".into(),
            "src/dotted.name.ts".into(),
            "src/lib/index.ts".into(),
            "src/module.cjs".into(),
            "tools/check.py".into(),
            "src/collision.js".into(),
            "src/collision.ts".into(),
        ]);
        assert_eq!(
            resolve_path(
                "src/lib/findings.ts",
                "../../scripts/source-mode.mjs",
                &files,
                false
            )
            .as_deref(),
            Some("scripts/source-mode.mjs")
        );
        assert_eq!(
            resolve_path(
                "src/lib/findings.ts",
                "../publication-schema",
                &files,
                false
            )
            .as_deref(),
            Some("src/publication-schema.ts")
        );
        assert_eq!(
            resolve_path("src/lib/findings.ts", "../dotted.name", &files, false).as_deref(),
            Some("src/dotted.name.ts")
        );
        assert_eq!(
            resolve_path("src/lib/findings.ts", "../module.cjs", &files, false).as_deref(),
            Some("src/module.cjs")
        );
        assert_eq!(
            resolve_path("package.json", "./tools/check.py", &files, true).as_deref(),
            Some("tools/check.py")
        );
        assert_eq!(
            resolve_path("src/lib/findings.ts", "..\\outside", &files, false),
            None
        );
        assert_eq!(
            resolve_path("src/lib/findings.ts", "..", &files, false),
            None
        );
        assert_eq!(
            resolve_path("src/lib/findings.ts", "../collision", &files, false),
            None
        );
        assert_eq!(
            resolve_path("src/lib/findings.ts", "../../../outside", &files, false),
            None
        );
    }
}
