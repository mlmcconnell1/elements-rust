//! JavaScript and TypeScript syntax facts shared by standalone and embedded scripts.
//!
//! For imports, `raw` is always the original module specifier. `imported_name`
//! encodes each binding as `value:<name>`, `type:<name>`, optionally followed
//! by ` as <local-name>`; namespace and side-effect imports use `value:*`.

use std::collections::BTreeSet;

use crate::extraction::{
    Confidence, ExtractionResult, ExtractionWarning, ImportFact, ImportKind, ImportScope,
    SymbolFact, SymbolKind,
};

/// Appends declarations and module references found in a JavaScript or TypeScript region.
pub(super) fn append_script(
    result: &mut ExtractionResult,
    source: &str,
    typescript: bool,
    line_offset: usize,
) {
    let mut parser = tree_sitter::Parser::new();
    let language = if typescript {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    } else {
        tree_sitter_javascript::LANGUAGE.into()
    };
    if parser.set_language(&language).is_err() {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    if tree.root_node().has_error() {
        let error = first_error(tree.root_node());
        result.facts.parse_confidence = Confidence::new(0.5).unwrap_or(Confidence::CERTAIN);
        result.warnings.push(ExtractionWarning {
            code: "script_parse_recovery".into(),
            message: "script contains malformed syntax; recovered facts may be incomplete".into(),
            path: result.facts.path.clone(),
            line: error.map(|node| node.start_position().row + line_offset + 1),
        });
    }
    let first_import = result.facts.imports.len();
    visit(tree.root_node(), source, result, line_offset, &[], false);
    if !tree.root_node().has_error() && source.contains("readFileSync") {
        stylesheet_reads(tree.root_node(), source, first_import, result);
    }
    if source.contains("astro:content") {
        super::routes::inspect_script(result, tree.root_node(), source, line_offset);
    }
}

fn stylesheet_reads(
    root: tree_sitter::Node<'_>,
    source: &str,
    first_import: usize,
    result: &mut ExtractionResult,
) {
    // Embedded script regions in one Astro file have separate bindings.
    let fs_bindings: BTreeSet<_> = result.facts.imports[first_import..]
        .iter()
        .filter(|fact| fact.raw == "node:fs" && !fact.is_reexport)
        .filter_map(|fact| {
            let binding = fact.imported_name.as_deref()?.strip_prefix("value:")?;
            let (name, local) = binding.split_once(" as ").unwrap_or((binding, binding));
            (name == "readFileSync").then(|| local.to_owned())
        })
        .collect();
    if fs_bindings.is_empty() || fs_bindings.contains("URL") {
        return;
    }
    // A declaration anywhere in the file makes scope resolution uncertain. Skip the
    // whole file rather than attributing a call to a shadowed binding.
    if has_shadow(root, source, &fs_bindings) {
        return;
    }
    collect_stylesheet_calls(root, source, &fs_bindings, result);
}

fn has_shadow(node: tree_sitter::Node<'_>, source: &str, bindings: &BTreeSet<String>) -> bool {
    fn pattern_has(node: tree_sitter::Node<'_>, source: &str, bindings: &BTreeSet<String>) -> bool {
        if matches!(
            node.kind(),
            "identifier" | "type_identifier" | "shorthand_property_identifier_pattern"
        ) {
            let name = &source[node.byte_range()];
            return name == "URL" || bindings.contains(name);
        }
        let mut cursor = node.walk();
        node.named_children(&mut cursor)
            .any(|child| pattern_has(child, source, bindings))
    }
    let bound = match node.kind() {
        "variable_declarator"
        | "function_declaration"
        | "function_expression"
        | "generator_function_declaration"
        | "generator_function"
        | "enum_declaration"
        | "class_declaration"
        | "class"
        | "catch_clause"
        | "for_in_statement"
        | "arrow_function" => node
            .child_by_field_name("name")
            .or_else(|| node.child_by_field_name("parameter"))
            .or_else(|| node.child_by_field_name("left"))
            .is_some_and(|pattern| pattern_has(pattern, source, bindings)),
        "formal_parameters" | "namespace_import" => pattern_has(node, source, bindings),
        "import_specifier" => node
            .child_by_field_name("alias")
            .or_else(|| node.child_by_field_name("name"))
            .is_some_and(|local| &source[local.byte_range()] == "URL"),
        "import_clause" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .filter(|child| child.kind() == "identifier")
                .any(|child| pattern_has(child, source, bindings))
        }
        _ => false,
    };
    if bound {
        return true;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| has_shadow(child, source, bindings))
}

fn collect_stylesheet_calls(
    root: tree_sitter::Node<'_>,
    source: &str,
    bindings: &BTreeSet<String>,
    result: &mut ExtractionResult,
) {
    if root.kind() == "call_expression" {
        let function = root.child_by_field_name("function");
        let valid_function = function.is_some_and(|function| {
            function.kind() == "identifier" && bindings.contains(&source[function.byte_range()])
        });
        if valid_function
            && let Some(args) = root.child_by_field_name("arguments")
            && let Some(url) = args
                .named_child(0)
                .filter(|arg| arg.kind() == "new_expression")
            && let Some(raw) = local_css_url(url, source)
        {
            push_import(
                result,
                &raw,
                "style:read".into(),
                false,
                ImportScope::Module,
            );
        }
    }
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        collect_stylesheet_calls(child, source, bindings, result);
    }
}

fn local_css_url(node: tree_sitter::Node<'_>, source: &str) -> Option<String> {
    let constructor = node.child_by_field_name("constructor")?;
    if source.get(constructor.byte_range())? != "URL" {
        return None;
    }
    let args = node.child_by_field_name("arguments")?;
    let path = args.named_child(0)?;
    let raw = string_value(path, source)?;
    if raw.contains(['\\', '%', '?', '#'])
        || !(raw.starts_with("./") || raw.starts_with("../"))
        || std::path::Path::new(&raw).extension()?.to_str()? != "css"
    {
        return None;
    }
    if args.named_child_count() != 2 {
        return None;
    }
    let base = args.named_child(1)?;
    (source.get(base.byte_range())? == "import.meta.url").then_some(raw)
}

fn first_error(node: tree_sitter::Node<'_>) -> Option<tree_sitter::Node<'_>> {
    if node.is_error() || node.is_missing() {
        return Some(node);
    }
    let mut cursor = node.walk();
    node.children(&mut cursor).find_map(first_error)
}

fn visit(
    node: tree_sitter::Node<'_>,
    source: &str,
    result: &mut ExtractionResult,
    line_offset: usize,
    parents: &[String],
    exported: bool,
) {
    if node.kind() == "export_statement" {
        export_facts(node, source, result, line_offset, parents);
        let declaration = named_child(node, "declaration");
        if declaration.is_none() && node.child_by_field_name("value").is_some() {
            result.facts.symbols.push(SymbolFact {
                name: "default".into(),
                qualified_name: "default".into(),
                kind: SymbolKind::Variable,
                exported: true,
                line_start: Some(node.start_position().row + line_offset + 1),
                line_end: Some(node.end_position().row + line_offset + 1),
                arity: None,
                is_async: false,
            });
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if declaration.is_some_and(|decl| decl.id() == child.id()) {
                visit(child, source, result, line_offset, parents, true);
            } else if node.child_by_field_name("value") == Some(child) {
                visit(child, source, result, line_offset, parents, false);
            }
        }
        return;
    }
    match node.kind() {
        "import_statement" => import_statement(node, source, result),
        "call_expression" => call_import(node, source, result),
        _ => {}
    }
    if is_symbol_node(node.kind()) {
        add_symbol(node, source, result, line_offset, parents, exported);
    }
    let mut nested = parents.to_vec();
    if matches!(
        node.kind(),
        "class_declaration"
            | "class"
            | "function_declaration"
            | "method_definition"
            | "variable_declarator"
            | "interface_declaration"
            | "generator_function_declaration"
    ) && let Some(name) = declaration_name(node, source)
    {
        nested.push(name);
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        let export_binding = exported && child.kind() == "variable_declarator";
        visit(child, source, result, line_offset, &nested, export_binding);
    }
}

fn is_symbol_node(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "interface_declaration"
            | "type_alias_declaration"
            | "variable_declarator"
            | "method_definition"
            | "method_signature"
            | "abstract_method_signature"
    )
}

fn add_symbol(
    node: tree_sitter::Node<'_>,
    source: &str,
    result: &mut ExtractionResult,
    offset: usize,
    parents: &[String],
    exported: bool,
) {
    let Some(name) = declaration_name(node, source) else {
        return;
    };
    let kind = match node.kind() {
        "function_declaration" | "generator_function_declaration" => SymbolKind::Function,
        "class_declaration" => SymbolKind::Class,
        "interface_declaration" => SymbolKind::Interface,
        "type_alias_declaration" => SymbolKind::Type,
        "method_definition" | "method_signature" | "abstract_method_signature" => {
            SymbolKind::Method
        }
        _ if node
            .child_by_field_name("value")
            .is_some_and(|value| value.kind() == "arrow_function") =>
        {
            SymbolKind::Function
        }
        _ if node
            .parent()
            .and_then(|parent| parent.child(0))
            .is_some_and(|token| token.kind() == "const") =>
        {
            SymbolKind::Constant
        }
        _ => SymbolKind::Variable,
    };
    let qualified_name = parents
        .iter()
        .chain(std::iter::once(&name))
        .cloned()
        .collect::<Vec<_>>()
        .join(".");
    let callable = node.child_by_field_name("parameters").or_else(|| {
        node.child_by_field_name("value")
            .and_then(|value| value.child_by_field_name("parameters"))
    });
    result.facts.symbols.push(SymbolFact {
        name,
        qualified_name,
        kind,
        exported,
        line_start: Some(node.start_position().row + offset + 1),
        line_end: Some(node.end_position().row + offset + 1),
        arity: callable.map(parameter_count).or_else(|| {
            node.child_by_field_name("value")?
                .child_by_field_name("parameter")
                .map(|_| 1)
        }),
        is_async: node.child_by_field_name("value").map_or_else(
            || source[node.byte_range()].trim_start().starts_with("async "),
            |value| {
                source[value.byte_range()]
                    .trim_start()
                    .starts_with("async ")
            },
        ),
    });
}

fn parameter_count(node: tree_sitter::Node<'_>) -> usize {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| !matches!(child.kind(), "comment" | "type_annotation"))
        .count()
}

fn declaration_name(node: tree_sitter::Node<'_>, source: &str) -> Option<String> {
    let name = node.child_by_field_name("name")?;
    // A destructuring pattern or computed property is not a single binding.
    if name.is_missing()
        || !matches!(
            name.kind(),
            "identifier"
                | "type_identifier"
                | "property_identifier"
                | "private_property_identifier"
        )
    {
        return None;
    }
    source.get(name.byte_range()).map(str::to_owned)
}

fn named_child<'a>(node: tree_sitter::Node<'a>, field: &str) -> Option<tree_sitter::Node<'a>> {
    node.child_by_field_name(field)
}

fn import_statement(node: tree_sitter::Node<'_>, source: &str, result: &mut ExtractionResult) {
    let Some(specifier) = node.child_by_field_name("source") else {
        return;
    };
    let Some(raw) = string_value(specifier, source) else {
        return;
    };
    let mut bindings = Vec::new();
    collect_import_bindings(node, source, false, &mut bindings);
    if bindings.is_empty() {
        bindings.push("value:*".to_owned());
    }
    for binding in bindings {
        push_import(result, &raw, binding, false, ImportScope::Module);
    }
}

fn collect_import_bindings(
    node: tree_sitter::Node<'_>,
    source: &str,
    type_only: bool,
    out: &mut Vec<String>,
) {
    let mut tokens = node.walk();
    let type_only = type_only
        || node
            .children(&mut tokens)
            .any(|child| child.kind() == "type");
    if node.kind() == "identifier" && node.parent().is_some_and(|p| p.kind() == "import_clause") {
        out.push(format!(
            "{}:default as {}",
            if type_only { "type" } else { "value" },
            &source[node.byte_range()]
        ));
        return;
    }
    if matches!(node.kind(), "import_specifier" | "export_specifier") {
        let imported = node
            .child_by_field_name("name")
            .or_else(|| node.named_child(0));
        if let Some(imported) = imported {
            let name = &source[imported.byte_range()];
            let alias = node
                .child_by_field_name("alias")
                .map(|a| format!(" as {}", &source[a.byte_range()]))
                .unwrap_or_default();
            out.push(format!(
                "{}:{name}{alias}",
                if type_only { "type" } else { "value" }
            ));
        }
        return;
    }
    if node.kind() == "namespace_import" {
        out.push(if type_only { "type:*" } else { "value:*" }.into());
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_import_bindings(child, source, type_only, out);
    }
}

fn export_facts(
    node: tree_sitter::Node<'_>,
    source: &str,
    result: &mut ExtractionResult,
    offset: usize,
    _parents: &[String],
) {
    let Some(specifier) = node.child_by_field_name("source") else {
        let mut cursor = node.walk();
        for child in node
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "export_clause")
        {
            let mut inner = child.walk();
            for spec in child
                .named_children(&mut inner)
                .filter(|child| child.kind() == "export_specifier")
            {
                let name = spec
                    .child_by_field_name("name")
                    .or_else(|| spec.named_child(0));
                if let Some(name) = name {
                    let name = &source[name.byte_range()];
                    if let Some(symbol) = result
                        .facts
                        .symbols
                        .iter_mut()
                        .rev()
                        .find(|symbol| symbol.name == name)
                    {
                        symbol.exported = true;
                    } else {
                        result.facts.symbols.push(SymbolFact {
                            name: name.to_owned(),
                            qualified_name: name.to_owned(),
                            kind: SymbolKind::Variable,
                            exported: true,
                            line_start: Some(spec.start_position().row + offset + 1),
                            line_end: Some(spec.end_position().row + offset + 1),
                            arity: None,
                            is_async: false,
                        });
                    }
                }
            }
        }
        return;
    };
    let Some(raw) = string_value(specifier, source) else {
        return;
    };
    let mut bindings = Vec::new();
    collect_import_bindings(node, source, false, &mut bindings);
    if bindings.is_empty() {
        bindings.push("value:*".into());
    }
    for binding in bindings {
        push_import(result, &raw, binding, true, ImportScope::Module);
    }
}

fn call_import(node: tree_sitter::Node<'_>, source: &str, result: &mut ExtractionResult) {
    let Some(function) = node.child_by_field_name("function") else {
        return;
    };
    let name = &source[function.byte_range()];
    if name != "import" && name != "require" {
        return;
    }
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return;
    };
    let Some(argument) = arguments.named_child(0) else {
        return;
    };
    let Some(raw) = string_value(argument, source) else {
        return;
    };
    push_import(
        result,
        &raw,
        if name == "import" {
            "value:dynamic".into()
        } else {
            "commonjs:require".into()
        },
        false,
        ImportScope::Module,
    );
}

fn string_value(node: tree_sitter::Node<'_>, source: &str) -> Option<String> {
    (node.kind() == "string").then(|| {
        source[node.byte_range()]
            .trim_matches(['\'', '"'])
            .to_owned()
    })
}

fn push_import(
    result: &mut ExtractionResult,
    raw: &str,
    binding: String,
    reexport: bool,
    scope: ImportScope,
) {
    result.facts.imports.push(ImportFact {
        module: Some(raw.into()),
        imported_name: Some(binding),
        imported_path: None,
        is_reexport: reexport,
        scope,
        raw: raw.into(),
        resolved_path: None,
        kind: if raw.starts_with('.') {
            ImportKind::Relative
        } else {
            ImportKind::External
        },
        confidence: Confidence::CERTAIN,
    });
}

#[cfg(test)]
mod tests {
    use super::append_script;
    use crate::extraction::{Confidence, ExtractionResult, FileFacts};

    fn facts() -> ExtractionResult {
        ExtractionResult {
            facts: FileFacts {
                path: "sample.ts".into(),
                language: "typescript".into(),
                package_name: None,
                module_name: None,
                imports: Vec::new(),
                symbols: Vec::new(),
                relations: Vec::new(),
                has_main: false,
                is_test: false,
                is_generated: false,
                lines_of_code: 0,
                parse_confidence: Confidence::CERTAIN,
            },
            warnings: Vec::new(),
        }
    }

    #[test]
    fn extracts_mixed_imports_arrows_nested_methods_and_exports() {
        let mut output = facts();
        append_script(
            &mut output,
            "import { type Shape, run as execute, plain } from './api';\nconst first = async (a, b) => a; const second = (x) => x;\nexport class Box { method(a, b) { return a; } }\nexport { execute };\nvoid import('./lazy');",
            true,
            3,
        );
        assert_eq!(output.facts.imports.len(), 4);
        assert_eq!(
            output
                .facts
                .imports
                .iter()
                .filter(|import| import.raw == "./api")
                .count(),
            3
        );
        assert!(
            output
                .facts
                .imports
                .iter()
                .any(|import| import.imported_name.as_deref() == Some("type:Shape"))
        );
        assert!(
            output
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.qualified_name == "Box.method" && symbol.arity == Some(2))
        );
        assert!(
            output
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.name == "first" && symbol.is_async && symbol.arity == Some(2))
        );
        assert!(
            output
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.name == "execute" && symbol.exported)
        );
        assert!(
            output
                .facts
                .imports
                .iter()
                .any(|import| import.raw == "./lazy"
                    && import.imported_name.as_deref() == Some("value:dynamic"))
        );
    }

    #[test]
    fn comments_strings_and_computed_imports_do_not_create_links_and_errors_warn() {
        let mut output = facts();
        append_script(
            &mut output,
            "// import './comment';\nconst text = \"import('./text')\";\nimport(target);\nfunction broken( {",
            false,
            0,
        );
        assert!(output.facts.imports.is_empty());
        assert!((output.facts.parse_confidence.get() - 0.5).abs() < f64::EPSILON);
        assert_eq!(output.warnings[0].line, Some(4));
    }

    #[test]
    fn extracts_only_unambiguous_static_css_reads() {
        let mut output = facts();
        append_script(
            &mut output,
            "import { readFileSync as read } from 'node:fs';\nconst a = read(new URL('./review.css', import.meta.url), 'utf8');\nread(new URL('../shared.css', import.meta.url));",
            false,
            0,
        );
        let styles = output
            .facts
            .imports
            .iter()
            .filter(|fact| fact.imported_name.as_deref() == Some("style:read"))
            .collect::<Vec<_>>();
        assert_eq!(styles.len(), 2);
        assert_eq!(styles[0].raw, "./review.css");
        assert_eq!(styles[1].raw, "../shared.css");
        assert!(
            styles
                .iter()
                .all(|fact| fact.module.as_deref() == Some(fact.raw.as_str()))
        );
    }

    #[test]
    fn skips_dynamic_remote_escaped_and_shadowed_stylesheet_reads() {
        let cases = [
            "import { readFileSync } from 'node:fs'; readFileSync(new URL(path, import.meta.url));",
            "import { readFileSync } from 'node:fs'; readFileSync(new URL('/review.css', import.meta.url));",
            "import { readFileSync } from 'node:fs'; readFileSync(new URL('https://example.test/a.css', import.meta.url));",
            "import { readFileSync } from 'node:fs'; readFileSync(new URL('./re\\\\view.css', import.meta.url));",
            "import { readFileSync } from 'node:fs'; function f(readFileSync) { readFileSync(new URL('./review.css', import.meta.url)); }",
            "import { readFileSync } from 'node:fs'; const f = (readFileSync) => readFileSync(new URL('./review.css', import.meta.url));",
            "import { readFileSync } from 'node:fs'; const { readFileSync: local } = fs; local(new URL('./review.css', import.meta.url));",
            "import { readFileSync } from 'node:fs'; readFileSync(new URL('./review.css', import.meta.url, extra));",
            "import { readFileSync } from 'node:fs'; readFileSync(new URL('./review%2ecss', import.meta.url));",
            "import { readFileSync } from 'node:fs'; readFileSync(new URL('./review.css', location));",
            "import { readFileSync } from 'node:fs'; import URL from 'url'; readFileSync(new URL('./review.css', import.meta.url));",
            "import type { readFileSync } from 'node:fs'; readFileSync(new URL('./review.css', import.meta.url));",
            "import { type readFileSync } from 'node:fs'; readFileSync(new URL('./review.css', import.meta.url));",
            "import { readFileSync } from 'node:fs/promises'; readFileSync(new URL('./review.css', import.meta.url));",
            "import { readFileSync } from 'node:fs'; const f = ({ readFileSync }) => readFileSync(new URL('./review.css', import.meta.url));",
            "import { readFileSync as read } from 'node:fs'; const f = read => read(new URL('./review.css', import.meta.url));",
            "import { readFileSync } from 'node:fs'; class A { load(URL: unknown) { readFileSync(new URL('./review.css', import.meta.url)); } }",
            "export { readFileSync } from 'node:fs'; readFileSync(new URL('./review.css', import.meta.url));",
        ];
        for source in cases {
            let mut output = facts();
            append_script(&mut output, source, true, 0);
            assert!(output.warnings.is_empty(), "{source}");
            assert!(
                !output
                    .facts
                    .imports
                    .iter()
                    .any(|fact| fact.imported_name.as_deref() == Some("style:read")),
                "{source}"
            );
        }
    }
}
