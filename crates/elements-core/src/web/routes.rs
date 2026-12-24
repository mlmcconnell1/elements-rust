//! Astro file routes, endpoint exports, and content collection declarations.

use crate::extraction::{
    ExtractionResult, ImportFact, ImportKind, ImportScope, SymbolFact, SymbolKind,
};

pub(super) fn append_routes(result: &mut ExtractionResult) {
    let Some(relative) = result.facts.path.strip_prefix("src/pages/") else {
        return;
    };
    if result.facts.language != "astro"
        && !result.facts.symbols.iter().any(|s| {
            s.exported
                && matches!(
                    s.name.as_str(),
                    "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "ALL"
                )
        })
    {
        return;
    }
    let Some((stem, "astro" | "ts" | "js")) = relative.rsplit_once('.') else {
        return;
    };
    let path = if stem == "index" {
        ""
    } else {
        stem.strip_suffix("/index").unwrap_or(stem)
    };
    result.facts.module_name = Some(format!("route:/{path}"));
}

/// Adds content collection facts from an already parsed JavaScript/TypeScript region.
pub(super) fn inspect_script(
    result: &mut ExtractionResult,
    root: tree_sitter::Node<'_>,
    source: &str,
    line_offset: usize,
) {
    let imported_bindings = result
        .facts
        .imports
        .iter()
        .filter_map(|fact| {
            if fact.raw != "astro:content" {
                return None;
            }
            let imported = fact.imported_name.as_deref()?.strip_prefix("value:")?;
            let (name, alias) = imported.split_once(" as ").unwrap_or((imported, imported));
            (name == "getCollection").then(|| alias.to_owned())
        })
        .collect::<Vec<_>>();
    let get_collection = if imported_bindings.len() == 1 {
        imported_bindings.first().cloned()
    } else {
        None
    };
    let binding = get_collection
        .as_deref()
        .filter(|name| !declared(root, source, name));
    visit(root, source, line_offset, binding, result);
}

fn visit(
    node: tree_sitter::Node<'_>,
    source: &str,
    line_offset: usize,
    get_collection: Option<&str>,
    result: &mut ExtractionResult,
) {
    match node.kind() {
        "variable_declarator" => {
            if result.facts.path == "src/content.config.ts"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| name.utf8_text(source.as_bytes()) == Ok("collections"))
                && let Some(object) = node
                    .child_by_field_name("value")
                    .filter(|value| value.kind() == "object")
            {
                for pair in named_children(object).filter(|child| child.kind() == "pair") {
                    let Some(key) = pair.child_by_field_name("key") else {
                        continue;
                    };
                    let Some(value) = pair.child_by_field_name("value") else {
                        continue;
                    };
                    if value.kind() == "call_expression"
                        && value
                            .child_by_field_name("function")
                            .is_some_and(|function| {
                                function.utf8_text(source.as_bytes()) == Ok("defineCollection")
                            })
                    {
                        let name = key
                            .utf8_text(source.as_bytes())
                            .unwrap_or("")
                            .trim_matches(['\"', '\'']);
                        if matches!(key.kind(), "property_identifier" | "string")
                            && !name.is_empty()
                            && name.trim() == name
                            && !name.contains('.')
                        {
                            add_collection(
                                result,
                                name,
                                pair.start_position().row + line_offset + 1,
                            );
                        }
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(function) = node.child_by_field_name("function")
                && get_collection
                    .is_some_and(|binding| function.utf8_text(source.as_bytes()) == Ok(binding))
                && let Some(argument) = node
                    .child_by_field_name("arguments")
                    .and_then(|args| args.named_child(0))
                && argument.kind() == "string"
            {
                let value = argument
                    .utf8_text(source.as_bytes())
                    .unwrap_or("")
                    .trim_matches(['\"', '\'']);
                if !value.is_empty() {
                    result.facts.imports.push(ImportFact {
                        module: None,
                        imported_name: Some(format!("collection:{value}")),
                        imported_path: None,
                        is_reexport: false,
                        scope: ImportScope::Local,
                        raw: "astro:content".into(),
                        resolved_path: None,
                        kind: ImportKind::External,
                        confidence: crate::extraction::Confidence::CERTAIN,
                    });
                }
            }
        }
        _ => {}
    }
    for child in named_children(node) {
        visit(child, source, line_offset, get_collection, result);
    }
}

// Conservatively skip regions with another declaration of the imported local name.
fn declared(node: tree_sitter::Node<'_>, source: &str, binding: &str) -> bool {
    if matches!(
        node.kind(),
        "variable_declarator"
            | "function_declaration"
            | "required_parameter"
            | "optional_parameter"
            | "arrow_function"
    ) && node
        .child_by_field_name("name")
        .or_else(|| node.child_by_field_name("pattern"))
        .or_else(|| node.child_by_field_name("parameter"))
        .is_some_and(|name| name.utf8_text(source.as_bytes()) == Ok(binding))
    {
        return true;
    }
    named_children(node).any(|child| declared(child, source, binding))
}
fn named_children(node: tree_sitter::Node<'_>) -> impl Iterator<Item = tree_sitter::Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .collect::<Vec<_>>()
        .into_iter()
}

fn add_collection(result: &mut ExtractionResult, name: &str, line: usize) {
    if result
        .facts
        .symbols
        .iter()
        .any(|symbol| symbol.qualified_name == format!("collections.{name}"))
    {
        return;
    }
    result.facts.symbols.push(SymbolFact {
        name: name.into(),
        qualified_name: format!("collections.{name}"),
        kind: SymbolKind::Constant,
        exported: false,
        line_start: Some(line),
        line_end: Some(line),
        arity: None,
        is_async: false,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extraction::{Confidence, FileFacts};

    fn result(path: &str, language: &str) -> ExtractionResult {
        ExtractionResult {
            facts: FileFacts {
                path: path.into(),
                language: language.into(),
                package_name: None,
                module_name: None,
                imports: Vec::new(),
                symbols: Vec::new(),
                relations: Vec::new(),
                has_main: false,
                is_test: false,
                is_generated: false,
                lines_of_code: 1,
                parse_confidence: Confidence::CERTAIN,
            },
            warnings: Vec::new(),
        }
    }

    #[test]
    fn preserves_compound_endpoint_suffix_and_exports() {
        use crate::extraction::{ExtractionInput, Extractor};
        use std::path::Path;
        let source = "export async function GET() { return new Response(); }";
        let input = ExtractionInput {
            repo_root: Path::new("."),
            relative_path: Path::new("src/pages/findings/[slug]/evidence.json.ts"),
            content: source.as_bytes(),
            test_paths: None,
        };
        let found = super::super::WebExtractor::new("typescript")
            .extract(input)
            .unwrap();
        assert_eq!(
            found.facts.module_name.as_deref(),
            Some("route:/findings/[slug]/evidence.json")
        );
        assert!(
            found
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.name == "GET" && symbol.exported)
        );
    }

    #[test]
    fn parses_astro_frontmatter_and_literal_collection_calls() {
        use crate::extraction::{ExtractionInput, Extractor};
        use std::path::Path;
        let source = "---\nimport { getCollection } from 'astro:content';\nconst entries = await getCollection('findings');\nexport async function getStaticPaths() { return []; }\n---\n<p />";
        let input = ExtractionInput {
            repo_root: Path::new("."),
            relative_path: Path::new("src/pages/findings/[slug].astro"),
            content: source.as_bytes(),
            test_paths: None,
        };
        let found = super::super::WebExtractor::new("astro")
            .extract(input)
            .unwrap();
        assert_eq!(
            found.facts.module_name.as_deref(),
            Some("route:/findings/[slug]")
        );
        assert!(
            found
                .facts
                .imports
                .iter()
                .any(
                    |fact| fact.imported_name.as_deref() == Some("collection:findings")
                        && fact.raw == "astro:content"
                )
        );
        assert!(
            found
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.name == "getStaticPaths")
        );
    }

    #[test]
    fn extracts_collection_declarations_from_config() {
        let mut found = result("src/content.config.ts", "typescript");
        let source = "import { defineCollection } from 'astro:content';\nexport const collections = { findings: defineCollection({ schema: publicationSchema }) };";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        super::inspect_script(&mut found, tree.root_node(), source, 0);
        assert!(
            found
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.qualified_name == "collections.findings"
                    && symbol.kind == SymbolKind::Constant)
        );
    }

    #[test]
    fn web_extractor_handles_crlf_frontmatter_and_decoys() {
        use crate::extraction::{ExtractionInput, Extractor};
        use std::path::Path;
        let source = "---\r\nimport { getCollection as readCollection } from 'astro:content';\r\nconst entries = await readCollection('findings');\r\nconst decoy = \"getCollection('fake')\";\r\nexport async function getStaticPaths() { return []; }\r\n---\r\n<p />";
        let input = ExtractionInput {
            repo_root: Path::new("."),
            relative_path: Path::new("src/pages/findings/[slug].astro"),
            content: source.as_bytes(),
            test_paths: None,
        };
        let found = super::super::WebExtractor::new("astro")
            .extract(input)
            .unwrap();
        assert_eq!(
            found.facts.module_name.as_deref(),
            Some("route:/findings/[slug]")
        );
        assert_eq!(
            found
                .facts
                .imports
                .iter()
                .filter(|fact| fact.imported_name.as_deref() == Some("collection:findings"))
                .count(),
            1
        );
        assert!(
            !found
                .facts
                .imports
                .iter()
                .any(|fact| fact.imported_name.as_deref() == Some("collection:fake"))
        );
        assert_eq!(
            found
                .facts
                .symbols
                .iter()
                .filter(|symbol| symbol.name == "getStaticPaths")
                .count(),
            1
        );
    }
}
