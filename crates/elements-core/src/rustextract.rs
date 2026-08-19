//! Conservative Rust source extraction using the Rust parser from `syn`.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
};

use syn::{Fields, ImplItem, Item, Type, UseTree, Visibility};

use crate::extraction::{
    Confidence, ExtractionInput, ExtractionResult, ExtractionWarning, Extractor, ExtractorError,
    ExtractorRegistry, FileFacts, ImportFact, ImportKind, RelationFact, RelationKind, SymbolFact,
    SymbolKind,
};

pub struct RustExtractor;

/// Returns canonical logical paths for inline modules declared in one file.
#[must_use]
pub fn inline_module_paths(content: &[u8], owning_module: &str) -> Vec<String> {
    let Ok(file) = syn::parse_file(&String::from_utf8_lossy(content)) else {
        return Vec::new();
    };
    let root = if owning_module == "crate" || owning_module.starts_with("crate::") {
        owning_module.to_owned()
    } else {
        format!("crate::{owning_module}")
    };
    let mut output = Vec::new();
    collect_inline_modules(&file.items, &root, &mut output);
    output
}

fn collect_inline_modules(items: &[Item], parent: &str, output: &mut Vec<String>) {
    for item in items {
        if let Item::Mod(module) = item
            && let Some((_, children)) = &module.content
        {
            let path = format!("{parent}::{}", module.ident);
            output.push(path.clone());
            collect_inline_modules(children, &path, output);
        }
    }
}

impl RustExtractor {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Registers the built-in Rust extractor.
    ///
    /// # Errors
    /// Returns a registry contract error when a Rust extractor is already
    /// registered.
    pub fn register(
        registry: &mut ExtractorRegistry,
    ) -> Result<(), crate::extraction::ContractError> {
        registry.register(Arc::new(Self))
    }
}

impl Default for RustExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl Extractor for RustExtractor {
    fn name(&self) -> &'static str {
        "rust"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["rs"]
    }
    fn detect(&self, input: ExtractionInput<'_>) -> bool {
        input
            .relative_path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("rs"))
    }
    fn extract(&self, input: ExtractionInput<'_>) -> Result<ExtractionResult, ExtractorError> {
        let path = slash_path(input.relative_path);
        let text = String::from_utf8_lossy(input.content);
        let generated = is_generated(&path, &text);
        let cargo = cargo_context(input.repo_root, input.relative_path);
        let parsed = syn::parse_file(&text);
        let is_test = cargo.as_ref().is_some_and(|context| context.test_target)
            || effective_test_status(
                input.repo_root,
                input.relative_path,
                parsed.as_ref().ok(),
                input.test_paths,
            );
        let mut facts = FileFacts {
            path: path.clone(),
            language: "rust".into(),
            package_name: cargo.as_ref().map(|context| context.name.clone()),
            module_name: cargo
                .as_ref()
                .and_then(|context| infer_module_name(&context.crate_relative_path))
                .or_else(|| infer_module_name(&path)),
            imports: Vec::new(),
            symbols: Vec::new(),
            relations: Vec::new(),
            has_main: false,
            is_test,
            is_generated: generated,
            lines_of_code: line_count(input.content),
            parse_confidence: Confidence::CERTAIN,
        };
        let mut warnings = Vec::new();
        let package_unresolved = cargo.is_none();
        if package_unresolved {
            facts.parse_confidence = Confidence::new(0.75).expect("constant confidence is valid");
        }
        match parsed {
            Ok(file) => extract_items(
                &file.items,
                &mut facts,
                input.repo_root,
                input.relative_path,
            ),
            Err(error) => {
                facts.parse_confidence =
                    Confidence::new(0.5).expect("constant confidence is valid");
                warnings.push(ExtractionWarning {
                    code: "rust_parse_recovery".into(),
                    message: error.to_string(),
                    path: path.clone(),
                    line: None,
                });
            }
        }
        if package_unresolved {
            warnings.push(ExtractionWarning {
                code: "rust_package_unresolved".into(),
                message: "file is not owned by a discovered Cargo package".into(),
                path,
                line: None,
            });
        }
        Ok(ExtractionResult { facts, warnings })
    }
}

#[allow(clippy::too_many_lines)]
fn extract_items(items: &[Item], facts: &mut FileFacts, repo_root: &Path, relative_path: &Path) {
    let local_types: BTreeSet<_> = items
        .iter()
        .filter_map(|item| match item {
            Item::Struct(value) => Some(value.ident.to_string()),
            Item::Enum(value) => Some(value.ident.to_string()),
            Item::Union(value) => Some(value.ident.to_string()),
            Item::Type(value) => Some(value.ident.to_string()),
            _ => None,
        })
        .collect();
    for item in items {
        match item {
            Item::Use(value) => {
                let mut paths = Vec::new();
                flatten_use(&value.tree, "", &mut paths);
                facts
                    .imports
                    .extend(paths.into_iter().map(|raw| ImportFact {
                        module: None,
                        imported_name: None,
                        imported_path: None,
                        is_reexport: false,
                        scope: crate::extraction::ImportScope::Module,
                        kind: classify_import(&raw),
                        raw,
                        resolved_path: None,
                        confidence: Confidence::CERTAIN,
                    }));
            }
            Item::Fn(value) => {
                let name = value.sig.ident.to_string();
                facts.has_main |= name == "main";
                facts.symbols.push(symbol(
                    name,
                    SymbolKind::Function,
                    &value.vis,
                    Some(value.sig.inputs.len()),
                    value.sig.asyncness.is_some(),
                ));
            }
            Item::Struct(value) => {
                let name = value.ident.to_string();
                facts.symbols.push(symbol(
                    name.clone(),
                    SymbolKind::Type,
                    &value.vis,
                    None,
                    false,
                ));
                extract_fields(&name, &value.fields, &mut facts.symbols);
            }
            Item::Enum(value) => facts.symbols.push(symbol(
                value.ident.to_string(),
                SymbolKind::Type,
                &value.vis,
                None,
                false,
            )),
            Item::Union(value) => {
                let name = value.ident.to_string();
                facts.symbols.push(symbol(
                    name.clone(),
                    SymbolKind::Type,
                    &value.vis,
                    None,
                    false,
                ));
                for field in &value.fields.named {
                    if let Some(ident) = &field.ident {
                        facts.symbols.push(member_symbol(
                            &name,
                            ident.to_string(),
                            SymbolKind::Field,
                            &field.vis,
                            None,
                        ));
                    }
                }
            }
            Item::Trait(value) => facts.symbols.push(symbol(
                value.ident.to_string(),
                SymbolKind::Interface,
                &value.vis,
                None,
                false,
            )),
            Item::Type(value) => facts.symbols.push(symbol(
                value.ident.to_string(),
                SymbolKind::Type,
                &value.vis,
                None,
                false,
            )),
            Item::Const(value) => facts.symbols.push(symbol(
                value.ident.to_string(),
                SymbolKind::Constant,
                &value.vis,
                None,
                false,
            )),
            Item::Static(value) => facts.symbols.push(symbol(
                value.ident.to_string(),
                SymbolKind::Variable,
                &value.vis,
                None,
                false,
            )),
            Item::Impl(value) => {
                if let Some(receiver) =
                    receiver_name(&value.self_ty).filter(|name| local_types.contains(name))
                {
                    if let Some((_, trait_path, _)) = &value.trait_
                        && let Some(trait_name) = trait_path
                            .segments
                            .last()
                            .map(|segment| segment.ident.to_string())
                        && items.iter().any(
                            |item| matches!(item, Item::Trait(item) if item.ident == trait_name),
                        )
                    {
                        facts.relations.push(RelationFact {
                            source: receiver.clone(),
                            target: trait_name,
                            kind: RelationKind::Implements,
                        });
                    }
                    for member in &value.items {
                        match member {
                            ImplItem::Fn(function) => facts.symbols.push(member_symbol(
                                &receiver,
                                function.sig.ident.to_string(),
                                SymbolKind::Method,
                                &function.vis,
                                Some(function.sig.inputs.len().saturating_sub(1)),
                            )),
                            ImplItem::Const(constant) => facts.symbols.push(member_symbol(
                                &receiver,
                                constant.ident.to_string(),
                                SymbolKind::Constant,
                                &constant.vis,
                                None,
                            )),
                            _ => {}
                        }
                    }
                }
            }
            Item::ExternCrate(value) => {
                let raw = value.ident.to_string();
                facts.imports.push(ImportFact {
                    module: None,
                    imported_name: None,
                    imported_path: None,
                    is_reexport: false,
                    scope: crate::extraction::ImportScope::Module,
                    kind: classify_import(&raw),
                    raw,
                    resolved_path: None,
                    confidence: Confidence::CERTAIN,
                });
            }
            Item::Mod(value) if value.content.is_none() => {
                let raw = value.ident.to_string();
                let resolved_path = external_module_path(
                    relative_path,
                    &raw,
                    module_path_override(&value.attrs).as_deref(),
                    repo_root,
                )
                .map(|path| slash_path(&path));
                facts.imports.push(ImportFact {
                    module: None,
                    imported_name: None,
                    imported_path: None,
                    is_reexport: false,
                    scope: crate::extraction::ImportScope::Module,
                    raw,
                    kind: if resolved_path.is_some() {
                        ImportKind::Internal
                    } else {
                        ImportKind::Unresolved
                    },
                    resolved_path,
                    confidence: Confidence::CERTAIN,
                });
            }
            _ => {}
        }
    }
}

fn extract_fields(receiver: &str, fields: &Fields, output: &mut Vec<SymbolFact>) {
    for field in fields {
        if let Some(ident) = &field.ident {
            output.push(member_symbol(
                receiver,
                ident.to_string(),
                SymbolKind::Field,
                &field.vis,
                None,
            ));
        }
    }
}

fn receiver_name(ty: &Type) -> Option<String> {
    let Type::Path(path) = ty else { return None };
    path.path
        .segments
        .last()
        .map(|segment| segment.ident.to_string())
}

fn member_symbol(
    receiver: &str,
    name: String,
    kind: SymbolKind,
    visibility: &Visibility,
    arity: Option<usize>,
) -> SymbolFact {
    SymbolFact {
        qualified_name: format!("{receiver}.{name}"),
        name,
        kind,
        exported: matches!(visibility, Visibility::Public(_)),
        line_start: None,
        line_end: None,
        arity,
        is_async: false,
    }
}

fn symbol(
    name: String,
    kind: SymbolKind,
    visibility: &Visibility,
    arity: Option<usize>,
    is_async: bool,
) -> SymbolFact {
    SymbolFact {
        qualified_name: name.clone(),
        name,
        kind,
        exported: matches!(visibility, Visibility::Public(_)),
        line_start: None,
        line_end: None,
        arity,
        is_async,
    }
}

fn flatten_use(tree: &UseTree, prefix: &str, output: &mut Vec<String>) {
    match tree {
        UseTree::Path(path) => flatten_use(
            &path.tree,
            &join_path(prefix, &path.ident.to_string()),
            output,
        ),
        UseTree::Name(name) => output.push(join_path(prefix, &name.ident.to_string())),
        UseTree::Rename(rename) => output.push(join_path(prefix, &rename.ident.to_string())),
        UseTree::Glob(_) => output.push(join_path(prefix, "*")),
        UseTree::Group(group) => {
            for item in &group.items {
                flatten_use(item, prefix, output);
            }
        }
    }
}

fn join_path(prefix: &str, segment: &str) -> String {
    if prefix.is_empty() {
        segment.into()
    } else {
        format!("{prefix}::{segment}")
    }
}
fn classify_import(raw: &str) -> ImportKind {
    match raw.split("::").next().unwrap_or_default() {
        "crate" | "self" | "super" => ImportKind::Internal,
        "std" | "core" | "alloc" | "proc_macro" | "test" => ImportKind::StandardLibrary,
        _ => ImportKind::External,
    }
}
fn slash_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
fn line_count(content: &[u8]) -> usize {
    String::from_utf8_lossy(content).lines().count()
}
fn is_test_path(path: &str) -> bool {
    path.starts_with("tests/")
        || path.contains("/tests/")
        || path.ends_with("_test.rs")
        || path.starts_with("benches/")
        || path.contains("/benches/")
        || path.starts_with("examples/")
        || path.contains("/examples/")
        || path.starts_with("fuzz/")
        || path.contains("/fuzz/")
}

fn effective_test_status(
    repo_root: &Path,
    relative_path: &Path,
    parsed: Option<&syn::File>,
    known_test_paths: Option<&BTreeSet<PathBuf>>,
) -> bool {
    let slash = slash_path(relative_path);
    if is_test_path(&slash) {
        return true;
    }
    if parsed.is_some_and(|file| has_cfg_test(&file.attrs)) {
        return true;
    }
    known_test_paths.map_or_else(
        || effective_rust_test_paths(repo_root).contains(relative_path),
        |paths| paths.contains(relative_path),
    )
}

fn has_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut test = false;
        let _ = attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("test") {
                test = true;
            }
            Ok(())
        });
        test
    })
}

/// Computes repository-relative Rust files reached from a test target or
/// `cfg(test)` module exactly once for a repository extraction pass.
#[must_use]
pub fn effective_rust_test_paths(repo_root: &Path) -> BTreeSet<PathBuf> {
    let Ok(files) = crate::datasource::Walker::default().walk(repo_root) else {
        return BTreeSet::new();
    };
    let mut edges = Vec::new();
    let mut tests = BTreeSet::new();
    for file in files.into_iter().filter(|file| {
        file.relative_path
            .extension()
            .is_some_and(|ext| ext == "rs")
    }) {
        let Ok(text) = std::fs::read_to_string(&file.absolute_path) else {
            continue;
        };
        let Ok(parsed) = syn::parse_file(&text) else {
            continue;
        };
        let parent_test = is_test_path(&slash_path(&file.relative_path))
            || cargo_context(repo_root, &file.relative_path)
                .is_some_and(|context| context.test_target)
            || has_cfg_test(&parsed.attrs);
        if parent_test {
            tests.insert(file.relative_path.clone());
        }
        for item in parsed.items {
            if let Item::Mod(module) = item
                && module.content.is_none()
                && let Some(child) = external_module_path(
                    &file.relative_path,
                    &module.ident.to_string(),
                    module_path_override(&module.attrs).as_deref(),
                    repo_root,
                )
            {
                edges.push((file.relative_path.clone(), child.clone()));
                if parent_test || has_cfg_test(&module.attrs) {
                    tests.insert(child);
                }
            }
        }
    }
    loop {
        let before = tests.len();
        for (parent, child) in &edges {
            if tests.contains(parent) {
                tests.insert(child.clone());
            }
        }
        if tests.len() == before {
            break;
        }
    }
    tests
}

fn external_module_path(
    parent: &Path,
    module: &str,
    override_path: Option<&str>,
    repo_root: &Path,
) -> Option<PathBuf> {
    let directory = parent.parent().unwrap_or_else(|| Path::new(""));
    if let Some(path) = override_path {
        let candidate = directory.join(path);
        return repo_root.join(&candidate).is_file().then_some(candidate);
    }
    let stem = parent.file_stem()?.to_str()?;
    let base = if matches!(stem, "lib" | "main" | "mod") {
        directory.to_path_buf()
    } else {
        directory.join(stem)
    };
    [
        base.join(format!("{module}.rs")),
        base.join(module).join("mod.rs"),
    ]
    .into_iter()
    .find(|candidate| repo_root.join(candidate).is_file())
}

fn module_path_override(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| {
        if !attr.path().is_ident("path") {
            return None;
        }
        let syn::Meta::NameValue(value) = &attr.meta else {
            return None;
        };
        let syn::Expr::Lit(value) = &value.value else {
            return None;
        };
        let syn::Lit::Str(value) = &value.lit else {
            return None;
        };
        Some(value.value())
    })
}
fn is_generated(path: &str, text: &str) -> bool {
    path.contains("/target/")
        || path.starts_with("target/")
        || text.lines().take(5).any(|line| {
            let line = line.to_ascii_lowercase();
            line.contains("code generated")
                || line.contains("automatically generated")
                || line.contains("@generated")
        })
}
fn infer_module_name(path: &str) -> Option<String> {
    let path = path.strip_suffix(".rs")?;
    let path = path.strip_prefix("src/").unwrap_or(path);
    let module = if path == "lib" || path == "main" {
        "crate".into()
    } else if let Some(parent) = path.strip_suffix("/mod") {
        format!("crate::{}", parent.replace('/', "::"))
    } else {
        format!("crate::{}", path.replace('/', "::"))
    };
    Some(module)
}

struct CargoContext {
    name: String,
    crate_relative_path: String,
    test_target: bool,
}

fn cargo_context(repo_root: &Path, relative_path: &Path) -> Option<CargoContext> {
    let mut directory = repo_root.join(relative_path).parent()?.to_path_buf();
    loop {
        let manifest = directory.join("Cargo.toml");
        if let Ok(contents) = std::fs::read_to_string(manifest) {
            let mut in_package = false;
            let mut package_name = None;
            let mut test_section = false;
            let mut test_paths = Vec::new();
            for raw_line in contents.lines() {
                let line = raw_line.trim();
                if line.starts_with('[') {
                    in_package = line == "[package]";
                    test_section = matches!(line, "[[test]]" | "[[bench]]" | "[[example]]");
                } else if in_package
                    && let Some(value) = line
                        .strip_prefix("name")
                        .and_then(|rest| rest.trim_start().strip_prefix('='))
                {
                    let value = value.trim();
                    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
                        package_name = Some(value[1..value.len() - 1].to_owned());
                    }
                } else if test_section && let Some(value) = manifest_string_value(line, "path") {
                    test_paths.push(value);
                }
            }
            if let Some(name) = package_name {
                let crate_relative_path = repo_root
                    .join(relative_path)
                    .strip_prefix(&directory)
                    .ok()?
                    .to_string_lossy()
                    .replace('\\', "/");
                let test_target = test_paths
                    .iter()
                    .any(|target| target == &crate_relative_path);
                return Some(CargoContext {
                    name,
                    crate_relative_path,
                    test_target,
                });
            }
        }
        if directory == repo_root || !directory.pop() {
            break;
        }
    }
    None
}

fn manifest_string_value(line: &str, key: &str) -> Option<String> {
    let value = line
        .strip_prefix(key)?
        .trim_start()
        .strip_prefix('=')?
        .trim();
    (value.len() >= 2 && value.starts_with('"') && value.ends_with('"'))
        .then(|| value[1..value.len() - 1].to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn extract(path: &str, source: &str) -> ExtractionResult {
        RustExtractor
            .extract(ExtractionInput {
                repo_root: Path::new("/repo"),
                relative_path: Path::new(path),
                content: source.as_bytes(),
                test_paths: None,
            })
            .unwrap()
    }

    #[test]
    fn extracts_imports_symbols_main_and_metadata() {
        let result = extract(
            "src/main.rs",
            "use std::{fmt, io::Read};\nuse crate::model::Node;\npub struct App;\ntrait Run {}\npub async fn start(a: u8) {}\nfn main() {}\n",
        );
        assert_eq!(result.facts.module_name.as_deref(), Some("crate"));
        assert_eq!(
            result
                .facts
                .imports
                .iter()
                .map(|item| item.raw.as_str())
                .collect::<Vec<_>>(),
            vec!["std::fmt", "std::io::Read", "crate::model::Node"]
        );
        assert!(result.facts.has_main);
        assert_eq!(result.facts.symbols.len(), 4);
        assert_eq!(result.facts.symbols[2].arity, Some(1));
        assert!(result.facts.symbols[2].is_async);
        assert_eq!(result.warnings[0].code, "rust_package_unresolved");
    }

    #[test]
    fn malformed_source_returns_conservative_result_and_warning() {
        let result = extract("src/broken.rs", "pub fn broken( {");
        assert!((result.facts.parse_confidence.get() - 0.5).abs() < f64::EPSILON);
        assert!(result.facts.symbols.is_empty());
        assert_eq!(result.warnings[0].code, "rust_parse_recovery");
    }

    #[test]
    fn flags_tests_generated_files_and_non_empty_final_line() {
        let result = extract("tests/generated_test.rs", "// @generated\nfn helper() {}");
        assert!(result.facts.is_test);
        assert!(result.facts.is_generated);
        assert_eq!(result.facts.lines_of_code, 2);
    }

    #[test]
    fn registry_dispatches_rust_extractor() {
        let mut registry = ExtractorRegistry::new();
        RustExtractor::register(&mut registry).unwrap();
        let result = registry
            .dispatch(ExtractionInput {
                repo_root: Path::new("/repo"),
                relative_path: Path::new("src/lib.rs"),
                content: b"pub struct Model;",
                test_paths: None,
            })
            .unwrap();
        assert_eq!(result.facts.language, "rust");
    }

    #[test]
    fn extracts_union_fields_methods_associated_consts_extern_crates_and_modules() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src")).unwrap();
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname = \"complete\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(root.path().join("src/child.rs"), "pub fn child() {}\n").unwrap();
        let source = "extern crate alloc;\nmod child;\npub trait Run { fn run(&self); }\npub struct Graph { pub nodes: usize, hidden: bool }\npub union Bits { pub word: u64 }\nimpl Graph { pub fn new() -> Self { todo!() } const EMPTY: usize = 0; }\nimpl Run for Graph { fn run(&self) {} }\n";
        let result = RustExtractor
            .extract(ExtractionInput {
                repo_root: root.path(),
                relative_path: Path::new("src/lib.rs"),
                content: source.as_bytes(),
                test_paths: None,
            })
            .unwrap();
        for qualified in [
            "Graph.nodes",
            "Graph.hidden",
            "Bits.word",
            "Graph.new",
            "Graph.EMPTY",
        ] {
            assert!(
                result
                    .facts
                    .symbols
                    .iter()
                    .any(|symbol| symbol.qualified_name == qualified),
                "missing {qualified}"
            );
        }
        assert!(
            result
                .facts
                .imports
                .iter()
                .any(|import| import.raw == "alloc" && import.kind == ImportKind::StandardLibrary)
        );
        assert!(
            result
                .facts
                .imports
                .iter()
                .any(|import| import.raw == "child"
                    && import.resolved_path.as_deref() == Some("src/child.rs"))
        );
        assert!(result.warnings.is_empty());
        assert!(
            result
                .facts
                .relations
                .iter()
                .any(|relation| relation.source == "Graph" && relation.target == "Run")
        );
    }

    #[test]
    fn discovers_nearest_cargo_package_without_guessing() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("crates/core/src")).unwrap();
        std::fs::write(root.path().join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(
            root.path().join("crates/core/Cargo.toml"),
            "[package]\nname = \"fixture-core\"\n",
        )
        .unwrap();
        let result = RustExtractor
            .extract(ExtractionInput {
                repo_root: root.path(),
                relative_path: Path::new("crates/core/src/lib.rs"),
                content: b"pub struct Core;",
                test_paths: None,
            })
            .unwrap();
        assert_eq!(result.facts.package_name.as_deref(), Some("fixture-core"));
        assert_eq!(result.facts.module_name.as_deref(), Some("crate"));
    }

    #[test]
    fn cargo_test_targets_and_cfg_containment_are_effectively_tests() {
        let root = tempfile::tempdir().unwrap();
        for path in [
            "src",
            "src/test_support",
            "qa",
            "tests",
            "benches",
            "examples",
            "fuzz/fuzz_targets",
        ] {
            std::fs::create_dir_all(root.path().join(path)).unwrap();
        }
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname = \"fixture\"\n\n[[test]]\nname = \"custom\"\npath = \"qa/custom.rs\"\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("src/lib.rs"),
            "#[cfg(test)] mod test_support;\npub fn production() {}\n",
        )
        .unwrap();
        std::fs::write(root.path().join("src/test_support.rs"), "mod nested;\n").unwrap();
        std::fs::write(
            root.path().join("src/test_support/nested.rs"),
            "pub fn helper() {}\n",
        )
        .unwrap();
        for path in [
            "qa/custom.rs",
            "tests/api.rs",
            "benches/load.rs",
            "examples/demo.rs",
            "fuzz/fuzz_targets/input.rs",
        ] {
            std::fs::write(root.path().join(path), "fn entry() {}\n").unwrap();
        }

        let test_paths = effective_rust_test_paths(root.path());
        let check = |path: &str| {
            RustExtractor
                .extract(ExtractionInput {
                    repo_root: root.path(),
                    relative_path: Path::new(path),
                    content: &std::fs::read(root.path().join(path)).unwrap(),
                    test_paths: Some(&test_paths),
                })
                .unwrap()
                .facts
                .is_test
        };
        assert!(
            !check("src/lib.rs"),
            "mixed production file must remain production"
        );
        for path in [
            "qa/custom.rs",
            "src/test_support.rs",
            "src/test_support/nested.rs",
            "tests/api.rs",
            "benches/load.rs",
            "examples/demo.rs",
            "fuzz/fuzz_targets/input.rs",
        ] {
            assert!(check(path), "{path} should inherit effective test status");
        }
    }

    #[test]
    fn crate_level_cfg_test_marks_whole_file() {
        let result = extract("src/support.rs", "#![cfg(test)]\npub fn helper() {}\n");
        assert!(result.facts.is_test);
    }

    #[test]
    fn path_attribute_resolves_external_module_without_guessing() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src/platform")).unwrap();
        std::fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname=\"fixture\"\n",
        )
        .unwrap();
        std::fs::write(
            root.path().join("src/platform/unix.rs"),
            "pub fn run() {}\n",
        )
        .unwrap();
        let result = RustExtractor
            .extract(ExtractionInput {
                repo_root: root.path(),
                relative_path: Path::new("src/lib.rs"),
                content: b"#[path = \"platform/unix.rs\"] mod system;",
                test_paths: None,
            })
            .unwrap();
        assert_eq!(result.facts.imports[0].raw, "system");
        assert_eq!(
            result.facts.imports[0].resolved_path.as_deref(),
            Some("src/platform/unix.rs")
        );
        assert_eq!(result.facts.imports[0].kind, ImportKind::Internal);
    }
}
