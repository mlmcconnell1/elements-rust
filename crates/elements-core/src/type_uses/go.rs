//! Syntax evidence for explicit Go type uses.

use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::{Node, Parser, Tree};

use super::{Evidence, Role, Site, SourceFile, TypeAnchor, nodes};

const DOT_IMPORTS: &str = "\0dot-imports";

#[derive(Clone, Debug)]
struct ImportBinding {
    path: String,
    package: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Resolution {
    Target,
    Other,
    Unknown,
}

/// Finds parameter, result, field, and typed composite literal uses of `target`.
///
/// Go build selection is not evaluated. A syntax tree with recovery errors or
/// unresolved package/import context produces limits or unconfirmed sites.
pub fn analyze(files: &[SourceFile], types: &[TypeAnchor], target: &TypeAnchor) -> Evidence {
    let mut evidence = Evidence::default();
    let mut parser = Parser::new();
    if parser
        .set_language(&tree_sitter_go::LANGUAGE.into())
        .is_err()
    {
        evidence.limits.push("go.grammar_unavailable".into());
        return evidence;
    }

    let parsed = files
        .iter()
        .filter(|file| is_go_file(&file.path))
        .filter_map(|file| parser.parse(&file.source, None).map(|tree| (file, tree)))
        .collect::<Vec<_>>();
    let default_packages = default_package_names(files);

    for (file, tree) in &parsed {
        if has_build_constraints(&file.source) {
            evidence.limits.push("go.build_tags_not_evaluated".into());
        }
        if tree.root_node().has_error() {
            evidence
                .limits
                .push(format!("{}:go.syntax_recovery", file.path));
        }
        let imports = import_bindings(tree.root_node(), &file.source, &default_packages);
        if nodes(tree.root_node())
            .any(|node| node.kind() == "dot" || node.kind() == "blank_identifier")
        {
            evidence
                .limits
                .push(format!("{}:go.dot_or_blank_import", file.path));
        }
        if nodes(tree.root_node()).any(|node| {
            node.kind() == "import_spec"
                && node.child_by_field_name("path").is_some_and(|path| {
                    unquote_import_path(node_text(path, &file.source)).is_none()
                })
        }) {
            evidence
                .limits
                .push(format!("{}:go.import_path_unsupported", file.path));
        }
        if imports.values().any(Option::is_none) {
            evidence
                .limits
                .push(format!("{}:go.import_context_incomplete", file.path));
        }
        if tree.root_node().has_error() {
            continue;
        }
        analyze_tree(file, tree, types, target, &imports, &mut evidence);
    }

    evidence.sites.sort();
    evidence.sites.dedup();
    evidence.limits.sort();
    evidence.limits.dedup();
    evidence
}

fn is_go_file(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("go"))
}

fn has_build_constraints(source: &str) -> bool {
    source
        .lines()
        .take_while(|line| line.trim().is_empty() || line.trim_start().starts_with("//"))
        .any(|line| line.contains("//go:build") || line.contains("// +build"))
}

fn default_package_names(files: &[SourceFile]) -> BTreeMap<String, BTreeSet<String>> {
    let mut names = BTreeMap::<String, BTreeSet<String>>::new();
    for file in files {
        if !is_go_file(&file.path)
            || file.path.ends_with("_test.go")
            || file.module.is_empty()
            || file.package.is_empty()
        {
            continue;
        }
        names
            .entry(file.module.clone())
            .or_default()
            .insert(file.package.clone());
    }
    names
}

fn import_bindings(
    root: Node<'_>,
    source: &str,
    default_packages: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, Option<ImportBinding>> {
    let mut result = BTreeMap::<String, Option<ImportBinding>>::new();
    for import in nodes(root).filter(|node| node.kind() == "import_spec") {
        let Some(path_node) = import.child_by_field_name("path") else {
            continue;
        };
        let Some(path) = unquote_import_path(node_text(path_node, source)) else {
            continue;
        };
        let explicit_name = import.child_by_field_name("name");
        let (local_name, package) = match explicit_name {
            Some(name) if name.kind() == "blank_identifier" => continue,
            Some(name) if name.kind() == "dot" => (
                DOT_IMPORTS.to_owned(),
                unique_package(default_packages.get(&path)),
            ),
            Some(name) => (
                node_text(name, source).to_owned(),
                unique_package(default_packages.get(&path)),
            ),
            None => {
                let Some(package) = unique_package(default_packages.get(&path)) else {
                    result.insert(path.clone(), None);
                    continue;
                };
                (package.clone(), Some(package))
            }
        };
        let binding = Some(ImportBinding { path, package });
        match result.get_mut(&local_name) {
            Some(existing) => *existing = None,
            None => {
                result.insert(local_name, binding);
            }
        }
    }
    result
}

fn unique_package(packages: Option<&BTreeSet<String>>) -> Option<String> {
    let packages = packages?;
    (packages.len() == 1)
        .then(|| packages.first().cloned())
        .flatten()
}

fn unquote_import_path(value: &str) -> Option<String> {
    if value.starts_with('`') && value.ends_with('`') {
        return Some(value[1..value.len() - 1].to_owned());
    }
    if value.starts_with('"') && value.ends_with('"') {
        let value = &value[1..value.len() - 1];
        return (!value.contains('\\')).then(|| value.to_owned());
    }
    None
}

fn analyze_tree(
    file: &SourceFile,
    tree: &Tree,
    types: &[TypeAnchor],
    target: &TypeAnchor,
    imports: &BTreeMap<String, Option<ImportBinding>>,
    evidence: &mut Evidence,
) {
    for node in nodes(tree.root_node()) {
        match node.kind() {
            "function_declaration" | "method_declaration" | "method_elem" => {
                analyze_callable(file, node, types, target, imports, evidence);
            }
            "field_declaration" => {
                if let Some(ty) = node.child_by_field_name("type") {
                    record_type(
                        file,
                        ty,
                        Role::Stores,
                        "field_type",
                        &owner_for(node, file),
                        types,
                        target,
                        imports,
                        evidence,
                    );
                }
            }
            "composite_literal" => {
                if let Some(ty) = node.child_by_field_name("type") {
                    record_type(
                        file,
                        ty,
                        Role::Constructs,
                        "composite_literal_type",
                        &owner_for(node, file),
                        types,
                        target,
                        imports,
                        evidence,
                    );
                }
            }
            _ => {}
        }
    }
}

fn analyze_callable(
    file: &SourceFile,
    callable: Node<'_>,
    types: &[TypeAnchor],
    target: &TypeAnchor,
    imports: &BTreeMap<String, Option<ImportBinding>>,
    evidence: &mut Evidence,
) {
    let owner = owner_for(callable, file);
    if let Some(receiver) = callable.child_by_field_name("receiver") {
        record_parameter_list(
            file,
            receiver,
            &owner,
            Role::Accepts,
            types,
            target,
            imports,
            evidence,
        );
    }
    if let Some(parameters) = callable.child_by_field_name("parameters") {
        record_parameter_list(
            file,
            parameters,
            &owner,
            Role::Accepts,
            types,
            target,
            imports,
            evidence,
        );
    }
    if let Some(result) = callable.child_by_field_name("result") {
        if result.kind() == "parameter_list" {
            record_parameter_list(
                file,
                result,
                &owner,
                Role::Returns,
                types,
                target,
                imports,
                evidence,
            );
        } else {
            record_type(
                file,
                result,
                Role::Returns,
                "result_type",
                &owner,
                types,
                target,
                imports,
                evidence,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_parameter_list(
    file: &SourceFile,
    parameters: Node<'_>,
    owner: &str,
    role: Role,
    types: &[TypeAnchor],
    target: &TypeAnchor,
    imports: &BTreeMap<String, Option<ImportBinding>>,
    evidence: &mut Evidence,
) {
    for parameter in (0..parameters.named_child_count())
        .filter_map(|index| parameters.named_child(index))
        .filter(|node| {
            matches!(
                node.kind(),
                "parameter_declaration" | "variadic_parameter_declaration"
            )
        })
    {
        if let Some(ty) = parameter.child_by_field_name("type") {
            record_type(
                file,
                ty,
                role,
                if role == Role::Returns {
                    "result_type"
                } else {
                    "parameter_type"
                },
                owner,
                types,
                target,
                imports,
                evidence,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_type(
    file: &SourceFile,
    ty: Node<'_>,
    role: Role,
    syntax: &str,
    owner: &str,
    types: &[TypeAnchor],
    target: &TypeAnchor,
    imports: &BTreeMap<String, Option<ImportBinding>>,
    evidence: &mut Evidence,
) {
    let literal_type = if ty.kind() == "generic_type" {
        ty.child_by_field_name("type")
    } else {
        Some(ty)
    };
    for candidate in nodes(ty).filter(|node| is_type_name(*node)) {
        if role == Role::Constructs && Some(candidate) != literal_type {
            continue;
        }
        if type_name(candidate, &file.source) != target.name {
            continue;
        }
        let resolution = resolve(candidate, file, types, target, imports);
        if resolution == Resolution::Other {
            continue;
        }
        let qualifier = candidate.child_by_field_name("package");
        let name = node_text(qualifier.unwrap_or(candidate), &file.source);
        let shadowed = name_is_shadowed(candidate, name, &file.source);
        let confirmed = resolution == Resolution::Target && !shadowed;
        let reason = if shadowed {
            Some(
                if qualifier.is_some() {
                    "go.import_name_shadowed"
                } else {
                    "go.type_name_shadowed"
                }
                .into(),
            )
        } else if !confirmed {
            Some("go.type_name_unresolved".into())
        } else {
            None
        };
        evidence.sites.push(Site {
            path: file.path.clone(),
            line: candidate.start_position().row + 1,
            column: candidate.start_position().column + 1,
            owner: owner.to_owned(),
            role,
            syntax: syntax.to_owned(),
            written: node_text(candidate, &file.source).to_owned(),
            confirmed,
            reason,
        });
    }
}

fn is_type_name(node: Node<'_>) -> bool {
    node.kind() == "qualified_type"
        || (node.kind() == "type_identifier"
            && node
                .parent()
                .is_none_or(|parent| parent.kind() != "qualified_type"))
}

fn type_name<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    if node.kind() == "qualified_type" {
        node.child_by_field_name("name")
            .map(|name| node_text(name, source))
            .unwrap_or_default()
    } else {
        node_text(node, source)
    }
}

fn resolve(
    candidate: Node<'_>,
    file: &SourceFile,
    types: &[TypeAnchor],
    target: &TypeAnchor,
    imports: &BTreeMap<String, Option<ImportBinding>>,
) -> Resolution {
    let name = type_name(candidate, &file.source);
    let (module, package) = if candidate.kind() == "qualified_type" {
        let Some(alias_node) = candidate.child_by_field_name("package") else {
            return Resolution::Unknown;
        };
        let Some(Some(binding)) = imports.get(node_text(alias_node, &file.source)) else {
            return Resolution::Unknown;
        };
        if binding.path != target.module {
            return Resolution::Other;
        }
        let Some(package) = binding.package.as_deref() else {
            return Resolution::Unknown;
        };
        (binding.path.as_str(), package)
    } else {
        (file.module.as_str(), file.package.as_str())
    };
    if module.is_empty() || package.is_empty() {
        return if name == target.name && package == target.package {
            Resolution::Unknown
        } else {
            Resolution::Other
        };
    }
    if candidate.kind() != "qualified_type"
        && let Some(dot_import) = imports.get(DOT_IMPORTS)
    {
        match dot_import {
            Some(binding)
                if binding.path == target.module
                    && binding.package.as_deref() == Some(target.package.as_str()) =>
            {
                return Resolution::Unknown;
            }
            None => return Resolution::Unknown,
            Some(_) => {}
        }
    }
    let candidates = types
        .iter()
        .filter(|anchor| {
            anchor.name == name && anchor.module == module && anchor.package == package
        })
        .collect::<Vec<_>>();
    match candidates.as_slice() {
        [anchor] if anchor.id == target.id => Resolution::Target,
        [] if module == target.module && package == target.package && name == target.name => {
            Resolution::Unknown
        }
        [_] | [] => Resolution::Other,
        _ => Resolution::Unknown,
    }
}

fn owner_for(node: Node<'_>, file: &SourceFile) -> String {
    let mut current = Some(node);
    while let Some(ancestor) = current {
        match ancestor.kind() {
            "method_elem" => {
                let name = ancestor
                    .child_by_field_name("name")
                    .map_or("<anonymous>", |name| node_text(name, &file.source));
                let interface_name = ancestor
                    .parent()
                    .and_then(|parent| parent.parent())
                    .filter(|parent| parent.kind() == "type_spec")
                    .and_then(|parent| parent.child_by_field_name("name"))
                    .map(|name| node_text(name, &file.source));
                return interface_name.map_or_else(
                    || name.to_owned(),
                    |interface| format!("{interface}.{name}"),
                );
            }
            "function_declaration" | "method_declaration" => {
                let name = ancestor
                    .child_by_field_name("name")
                    .map_or("<anonymous>", |name| node_text(name, &file.source));
                if let Some(receiver) = ancestor.child_by_field_name("receiver") {
                    let receiver_type = nodes(receiver)
                        .find(|child| matches!(child.kind(), "type_identifier" | "qualified_type"))
                        .map(|ty| {
                            node_text(ty, &file.source)
                                .trim_start_matches('*')
                                .to_owned()
                        });
                    return receiver_type
                        .map_or_else(|| name.to_owned(), |receiver| format!("{receiver}.{name}"));
                }
                return name.to_owned();
            }
            "type_spec" => {
                if let Some(name) = ancestor.child_by_field_name("name") {
                    return node_text(name, &file.source).to_owned();
                }
            }
            "var_spec" | "const_spec" => {
                if let Some(name) = field_children(ancestor, "name").next() {
                    return node_text(name, &file.source).to_owned();
                }
            }
            _ => {}
        }
        current = ancestor.parent();
    }
    format!("{}:{}", file.module, file.package)
}

fn name_is_shadowed(literal: Node<'_>, alias: &str, source: &str) -> bool {
    let mut current = Some(literal);
    while let Some(ancestor) = current {
        if ancestor
            .child_by_field_name("type_parameters")
            .is_some_and(|list| {
                nodes(list)
                    .filter(|n| n.kind() == "type_parameter_declaration")
                    .any(|n| field_children(n, "name").any(|name| node_text(name, source) == alias))
            })
        {
            return true;
        }
        if ancestor.kind() == "block"
            && (0..ancestor.named_child_count())
                .filter_map(|index| ancestor.named_child(index))
                .any(|child| prior_binding(child, literal.start_byte(), alias, source))
        {
            return true;
        }
        if matches!(
            ancestor.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) && ancestor
            .child_by_field_name("body")
            .is_some_and(|body| literal.start_byte() >= body.start_byte())
            && callable_binds_name(ancestor, alias, source)
        {
            return true;
        }
        if ancestor.kind() == "if_statement"
            && ancestor
                .child_by_field_name("initializer")
                .is_some_and(|initializer| binds_name(initializer, alias, source))
        {
            return true;
        }
        if ancestor.kind() == "for_statement" && loop_binds_name(ancestor, alias, source) {
            return true;
        }
        current = ancestor.parent();
    }
    false
}

fn loop_binds_name(statement: Node<'_>, name: &str, source: &str) -> bool {
    (0..statement.named_child_count())
        .filter_map(|index| statement.named_child(index))
        .any(|header| match header.kind() {
            "for_clause" => header
                .child_by_field_name("initializer")
                .is_some_and(|initializer| binds_name(initializer, name, source)),
            "range_clause" => {
                node_text(header, source).contains(":=")
                    && header.child_by_field_name("left").is_some_and(|left| {
                        nodes(left).any(|child| {
                            child.kind() == "identifier" && node_text(child, source) == name
                        })
                    })
            }
            _ => false,
        })
}

fn prior_binding(scope: Node<'_>, before: usize, name: &str, source: &str) -> bool {
    if scope.start_byte() > before {
        return false;
    }
    if scope.end_byte() <= before && binds_name(scope, name, source) {
        return true;
    }
    if scope.kind() == "block" {
        return false;
    }
    (0..scope.named_child_count())
        .filter_map(|index| scope.named_child(index))
        .any(|child| prior_binding(child, before, name, source))
}

fn callable_binds_name(callable: Node<'_>, name: &str, source: &str) -> bool {
    ["receiver", "parameters"].into_iter().any(|field| {
        callable
            .child_by_field_name(field)
            .is_some_and(|parameters| {
                field_children_recursive(parameters, "name")
                    .any(|node| node_text(node, source) == name)
            })
    })
}

fn binds_name(node: Node<'_>, name: &str, source: &str) -> bool {
    if node.kind() == "short_var_declaration" {
        return node.child_by_field_name("left").is_some_and(|left| {
            nodes(left)
                .any(|child| child.kind() == "identifier" && node_text(child, source) == name)
        });
    }
    if !matches!(
        node.kind(),
        "var_declaration" | "const_declaration" | "type_declaration"
    ) {
        return false;
    }
    field_children_recursive(node, "name").any(|child| node_text(child, source) == name)
}

fn field_children<'tree>(node: Node<'tree>, field: &str) -> impl Iterator<Item = Node<'tree>> {
    (0..node.child_count()).filter_map(move |index| {
        u32::try_from(index)
            .ok()
            .is_some_and(|index| node.field_name_for_child(index) == Some(field))
            .then(|| node.child(index))
            .flatten()
    })
}

fn field_children_recursive<'tree>(
    node: Node<'tree>,
    field: &'static str,
) -> impl Iterator<Item = Node<'tree>> {
    nodes(node).flat_map(move |ancestor| field_children(ancestor, field))
}

fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, package: &str, source: &str) -> SourceFile {
        let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
        SourceFile {
            path: path.into(),
            source: source.into(),
            package: package.into(),
            module: if directory.is_empty() {
                "example.com/app".into()
            } else {
                format!("example.com/app/{directory}")
            },
            ..SourceFile::default()
        }
    }

    fn anchor(id: &str, path: &str, package: &str) -> TypeAnchor {
        let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
        TypeAnchor {
            id: id.into(),
            path: path.into(),
            name: "Receipt".into(),
            qualified_name: format!("{directory}.Receipt"),
            package: package.into(),
            module: format!("example.com/app/{directory}"),
        }
    }

    #[test]
    fn extracts_explicit_uses_and_resolves_import_aliases() {
        let target = anchor("go:receipt-a", "a/receipt.go", "a");
        let other = anchor("go:receipt-b", "b/receipt.go", "b");
        let files = [
            file(
                "a/uses.go",
                "a",
                "package a\nfunc Accept(p *Receipt, more []*Receipt) (*Receipt, error) {\n return &Receipt{}, nil\n}\ntype Cache struct {\n Items []*Receipt\n}\ntype Repository interface { Find(id string) (*Receipt, error) }\n",
            ),
            file(
                "cmd/use.go",
                "main",
                "package main\nimport alias \"example.com/app/a\"\nfunc Load() (alias.Receipt, error) {\n return alias.Receipt{}, nil\n}\n",
            ),
        ];
        let evidence = analyze(&files, &[target.clone(), other], &target);

        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Accepts
                && site.written == "Receipt"
                && site.owner == "Accept"
                && site.confirmed
        }));
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Returns && site.written == "Receipt" && site.confirmed
        }));
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Stores
                && site.written == "Receipt"
                && site.owner == "Cache"
                && site.confirmed
        }));
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Constructs
                && site.written == "alias.Receipt"
                && site.owner == "Load"
                && site.confirmed
        }));
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Returns && site.owner == "Repository.Find" && site.confirmed
        }));
    }

    #[test]
    fn unicode_and_return_braces_do_not_create_constructor_evidence() {
        let target = anchor("go:receipt", "pkg/receipt.go", "pkg");
        let source = file(
            "pkg/use.go",
            "pkg",
            "package pkg\nfunc forward(名 Receipt) Receipt { return 名 }\n",
        );
        let evidence = analyze(&[source], std::slice::from_ref(&target), &target);
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Accepts && site.owner == "forward" && site.column == 18
        }));
        assert!(
            evidence
                .sites
                .iter()
                .any(|site| { site.role == Role::Returns && site.owner == "forward" })
        );
        assert!(
            evidence
                .sites
                .iter()
                .all(|site| site.role != Role::Constructs)
        );
    }

    #[test]
    fn field_names_are_not_treated_as_field_types() {
        let target = anchor("go:receipt", "pkg/receipt.go", "pkg");
        let source = file(
            "pkg/use.go",
            "pkg",
            "package pkg\ntype Receipt struct{}\ntype Holder struct { Receipt string; Value Receipt }\n",
        );
        let evidence = analyze(&[source], std::slice::from_ref(&target), &target);
        let stores = evidence
            .sites
            .iter()
            .filter(|site| site.role == Role::Stores)
            .collect::<Vec<_>>();
        assert_eq!(stores.len(), 1);
        assert_eq!(stores[0].written, "Receipt");
        assert_eq!(stores[0].owner, "Holder");
    }

    #[test]
    fn same_named_package_requires_exact_import_path_and_preserves_unknowns() {
        let target = anchor("go:receipt-a", "a/receipt.go", "a");
        let other = anchor("go:receipt-b", "b/receipt.go", "b");
        let source = file(
            "consumer/use.go",
            "consumer",
            "package consumer\nimport (\n a \"example.com/app/a\"\n b \"example.com/app/b\"\n)\nfunc Build() { _ = a.Receipt{}; _ = b.Receipt{}; _ = missing.Receipt{} }\n",
        );
        let files = [
            file("a/receipt.go", "a", "package a\ntype Receipt struct{}\n"),
            file("b/receipt.go", "b", "package b\ntype Receipt struct{}\n"),
            source,
        ];
        let evidence = analyze(&files, &[target.clone(), other], &target);
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Constructs && site.written == "a.Receipt" && site.confirmed
        }));
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Constructs && site.written == "missing.Receipt" && !site.confirmed
        }));
        assert!(
            evidence
                .sites
                .iter()
                .all(|site| site.written != "b.Receipt")
        );
    }

    #[test]
    fn import_aliases_are_resolved_per_file() {
        let target = anchor("go:receipt-a", "a/receipt.go", "a");
        let other = anchor("go:receipt-b", "b/receipt.go", "b");
        let files = [
            file("a/receipt.go", "a", "package a\ntype Receipt struct{}\n"),
            file("b/receipt.go", "b", "package b\ntype Receipt struct{}\n"),
            file(
                "consumer/first.go",
                "consumer",
                "package consumer\nimport store \"example.com/app/a\"\nfunc First() store.Receipt { return store.Receipt{} }\n",
            ),
            file(
                "consumer/second.go",
                "consumer",
                "package consumer\nimport store \"example.com/app/b\"\nfunc Second() store.Receipt { return store.Receipt{} }\n",
            ),
        ];
        let evidence = analyze(&files, &[target.clone(), other], &target);
        assert!(evidence.sites.iter().any(|site| {
            site.path == "consumer/first.go" && site.written == "store.Receipt" && site.confirmed
        }));
        assert!(
            evidence
                .sites
                .iter()
                .all(|site| site.path != "consumer/second.go")
        );
    }

    #[test]
    fn block_shadowing_makes_a_package_qualified_literal_unresolved() {
        let target = anchor("go:receipt", "a/receipt.go", "a");
        let source = file(
            "consumer/use.go",
            "consumer",
            "package consumer\nimport alias \"example.com/app/a\"\nfunc build() {\n alias := 1\n _ = alias.Receipt{}\n}\n",
        );
        let files = [
            file("a/receipt.go", "a", "package a\ntype Receipt struct{}\n"),
            source,
        ];
        let evidence = analyze(&files, std::slice::from_ref(&target), &target);
        let site = evidence
            .sites
            .iter()
            .find(|site| site.role == Role::Constructs)
            .expect("composite literal");
        assert!(!site.confirmed);
        assert_eq!(site.reason.as_deref(), Some("go.import_name_shadowed"));
        assert_eq!(site.owner, "build");
    }

    #[test]
    fn test_package_clause_does_not_share_unqualified_identity() {
        let target = anchor("go:receipt", "pkg/receipt.go", "pkg");
        let source = file(
            "pkg/use_test.go",
            "pkg_test",
            "package pkg_test\nfunc Build() Receipt { return Receipt{} }\n",
        );
        let evidence = analyze(&[source], std::slice::from_ref(&target), &target);
        assert!(evidence.sites.is_empty());
    }

    #[test]
    fn default_import_name_comes_from_the_witnessed_package_clause() {
        let target = anchor("go:receipt", "lib/v3/receipt.go", "receipts");
        let source = file(
            "consumer/use.go",
            "consumer",
            "package consumer\nimport \"example.com/app/lib/v3\"\nfunc Build() receipts.Receipt { return receipts.Receipt{} }\n",
        );
        let files = [
            file(
                "lib/v3/receipt.go",
                "receipts",
                "package receipts\ntype Receipt struct{}\n",
            ),
            source,
        ];
        let evidence = analyze(&files, std::slice::from_ref(&target), &target);
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Returns && site.written == "receipts.Receipt" && site.confirmed
        }));
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Constructs && site.written == "receipts.Receipt" && site.confirmed
        }));
    }

    #[test]
    fn ambiguous_default_package_name_stays_unresolved() {
        let target = anchor("go:receipt", "lib/receipt.go", "lib");
        let source = file(
            "consumer/use.go",
            "consumer",
            "package consumer\nimport \"example.com/app/lib\"\nfunc Build() { _ = lib.Receipt{} }\n",
        );
        let files = [
            file(
                "lib/receipt.go",
                "lib",
                "package lib\ntype Receipt struct{}\n",
            ),
            file(
                "lib/alternate.go",
                "alternate",
                "package alternate\ntype Receipt struct{}\n",
            ),
            source,
        ];
        let evidence = analyze(&files, std::slice::from_ref(&target), &target);
        assert!(evidence.sites.iter().any(|site| {
            site.written == "lib.Receipt" && !site.confirmed && site.reason.is_some()
        }));
        assert!(
            evidence
                .limits
                .iter()
                .any(|limit| limit.contains("go.import_context_incomplete"))
        );
    }

    #[test]
    fn similar_import_suffix_never_confirms_the_target() {
        let target = anchor("go:receipt", "lib/receipt.go", "lib");
        let source = file(
            "consumer/use.go",
            "consumer",
            "package consumer\nimport lib \"example.net/other/lib\"\nfunc Build() { _ = lib.Receipt{} }\n",
        );
        let files = [
            file(
                "lib/receipt.go",
                "lib",
                "package lib\ntype Receipt struct{}\n",
            ),
            source,
        ];
        let evidence = analyze(&files, std::slice::from_ref(&target), &target);
        assert!(evidence.sites.is_empty());
    }

    #[test]
    fn container_literals_and_local_types_do_not_construct_package_type() {
        let target = anchor("go:receipt", "lib/receipt.go", "lib");
        let source = file(
            "lib/receipt.go",
            "lib",
            "package lib\ntype Receipt struct{}\ntype Wrapper[T any] struct{}\nvar a = []Receipt{}\nvar b = Wrapper[Receipt]{}\nvar c = Receipt{}\ntype Generic[Receipt any] struct { V Receipt }\nfunc local() { type Receipt struct{}; _ = Receipt{} }\n",
        );
        let evidence = analyze(&[source], std::slice::from_ref(&target), &target);
        let confirmed: Vec<_> = evidence
            .sites
            .iter()
            .filter(|s| s.confirmed)
            .map(|s| (s.line, s.role))
            .collect();
        assert_eq!(confirmed, [(6, Role::Constructs)]);
    }

    #[test]
    fn dot_import_candidates_remain_unresolved_and_report_a_limit() {
        let target = anchor("go:receipt", "lib/receipt.go", "lib");
        let files = [
            file(
                "lib/receipt.go",
                "lib",
                "package lib\ntype Receipt struct{}\n",
            ),
            file(
                "consumer/use.go",
                "consumer",
                "package consumer\nimport . \"example.com/app/lib\"\nfunc Build() { _ = Receipt{} }\n",
            ),
        ];
        let evidence = analyze(&files, std::slice::from_ref(&target), &target);
        assert!(
            evidence.sites.iter().any(|site| {
                site.written == "Receipt" && !site.confirmed && site.reason.is_some()
            })
        );
        assert!(
            evidence
                .limits
                .iter()
                .any(|limit| limit.contains("go.dot_or_blank_import"))
        );
    }

    #[test]
    fn build_tagged_files_report_incomplete_selection_coverage() {
        let target = anchor("go:receipt", "pkg/receipt.go", "pkg");
        let source = file(
            "pkg/tagged.go",
            "pkg",
            "//go:build linux\n\npackage pkg\nfunc Build(r Receipt) Receipt { return r }\n",
        );
        let evidence = analyze(&[source], std::slice::from_ref(&target), &target);
        assert!(
            evidence
                .limits
                .iter()
                .any(|limit| limit == "go.build_tags_not_evaluated")
        );
    }
}
