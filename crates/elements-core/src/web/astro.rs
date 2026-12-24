//! Astro frontmatter, markup, scripts, and styles extraction.

use crate::extraction::{
    Confidence, ExtractionResult, ExtractionWarning, ImportFact, ImportKind, ImportScope,
};

pub(super) fn append_astro(result: &mut ExtractionResult, source: &str) {
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_astro_next::LANGUAGE.into())
        .is_err()
    {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let root = tree.root_node();
    if root.has_error() {
        result.facts.parse_confidence = Confidence::new(0.5).unwrap_or(Confidence::CERTAIN);
        result.warnings.push(ExtractionWarning {
            code: "astro_parse_recovery".into(),
            message: "Astro source contains malformed syntax; recovered facts may be incomplete"
                .into(),
            path: result.facts.path.clone(),
            line: Some(first_error(root).map_or(1, |node| node.start_position().row + 1)),
        });
    }
    let mut frontmatter = None;
    let mut scripts = Vec::new();
    let mut styles = Vec::new();
    let mut components = Vec::new();
    collect(
        root,
        source,
        &mut frontmatter,
        &mut scripts,
        &mut styles,
        &mut components,
    );
    if let Some((text, line)) = frontmatter {
        let before = result.facts.imports.len();
        super::script::append_script(result, text, true, line);
        let imported = result.facts.imports[before..].to_vec();
        for (alias, raw) in imported_aliases(&imported) {
            if components.iter().any(|name| name == &alias) {
                result
                    .facts
                    .imports
                    .push(usage_import(&raw, &format!("component:{alias}")));
            }
        }
    }
    for (text, line, src) in scripts {
        if let Some(path) = src {
            result
                .facts
                .imports
                .push(usage_import(&path, "script:client"));
        } else if !text.trim().is_empty() {
            super::script::append_script(result, text, true, line);
        }
    }
    for (text, line) in styles {
        super::css::append_css(result, text, line);
    }
}

fn collect<'a>(
    node: tree_sitter::Node<'a>,
    source: &'a str,
    frontmatter: &mut Option<(&'a str, usize)>,
    scripts: &mut Vec<(&'a str, usize, Option<String>)>,
    styles: &mut Vec<(&'a str, usize)>,
    components: &mut Vec<String>,
) {
    match node.kind() {
        "frontmatter" => {
            if let Some(block) = child_kind(node, "frontmatter_js_block") {
                *frontmatter = Some((&source[block.byte_range()], block.start_position().row));
            }
        }
        "script_element" => {
            let mut text = "";
            let mut line = node.start_position().row;
            let mut src = None;
            let mut javascript = true;
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "raw_text" {
                    text = &source[child.byte_range()];
                    line = child.start_position().row;
                }
                if child.kind() == "start_tag" {
                    let mut c = child.walk();
                    for attr in child.named_children(&mut c) {
                        if attr.kind() == "attribute"
                            && let Some((name, value)) = attribute_parts(attr, source)
                        {
                            if name == "src" {
                                src = value.filter(|path| is_local_script(path));
                            } else if name == "type" {
                                javascript = value.is_some_and(|kind| {
                                    matches!(
                                        kind.as_str(),
                                        "module" | "text/javascript" | "application/javascript"
                                    )
                                });
                            }
                        }
                    }
                }
            }
            scripts.push((if javascript { text } else { "" }, line, src));
        }
        "style_element" => {
            let mut c = node.walk();
            for child in node.named_children(&mut c) {
                if child.kind() == "raw_text" {
                    styles.push((&source[child.byte_range()], child.start_position().row));
                }
            }
        }
        "start_tag" | "self_closing_tag" => {
            if let Some(name) = child_kind(node, "tag_name") {
                let name = &source[name.byte_range()];
                if name.chars().next().is_some_and(char::is_uppercase) {
                    components.push(name.to_owned());
                }
            }
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect(child, source, frontmatter, scripts, styles, components);
    }
}

fn attribute_parts(node: tree_sitter::Node<'_>, source: &str) -> Option<(String, Option<String>)> {
    let name = child_kind(node, "attribute_name")?;
    let name = source[name.byte_range()].trim().to_owned();
    let mut cursor = node.walk();
    let value = node.named_children(&mut cursor).find_map(|child| {
        let candidate = match child.kind() {
            "attribute_value" => Some(child),
            "quoted_attribute_value" => child_kind(child, "attribute_value"),
            _ => None,
        }?;
        let value = source[candidate.byte_range()].trim();
        (!value.contains('{') && !value.contains('`'))
            .then(|| value.trim_matches(['\"', '\'']).to_owned())
    });
    Some((name, value))
}

fn is_local_script(path: &str) -> bool {
    if !(path.starts_with("./") || path.starts_with("../")) || path.contains(['?', '#']) {
        return false;
    }
    matches!(
        path.rsplit('.').next(),
        Some("js" | "mjs" | "cjs" | "ts" | "mts" | "cts")
    )
}

fn child_kind<'a>(node: tree_sitter::Node<'a>, kind: &str) -> Option<tree_sitter::Node<'a>> {
    let mut c = node.walk();
    node.named_children(&mut c)
        .find(|child| child.kind() == kind)
}
fn first_error(node: tree_sitter::Node<'_>) -> Option<tree_sitter::Node<'_>> {
    if node.is_error() || node.is_missing() {
        return Some(node);
    }
    let mut c = node.walk();
    node.children(&mut c).find_map(first_error)
}
fn imported_aliases(imports: &[ImportFact]) -> Vec<(String, String)> {
    imports
        .iter()
        .filter_map(|item| {
            let binding = item.imported_name.as_deref()?;
            let binding = binding.strip_prefix("value:")?;
            let alias = binding
                .split_once(" as ")
                .map_or(binding, |(_, alias)| alias);
            Some((alias.to_owned(), item.raw.clone()))
        })
        .collect()
}
fn usage_import(raw: &str, name: &str) -> ImportFact {
    ImportFact {
        module: Some(raw.into()),
        imported_name: Some(name.into()),
        imported_path: None,
        is_reexport: false,
        scope: ImportScope::Module,
        raw: raw.into(),
        resolved_path: None,
        kind: if raw.starts_with('.') {
            ImportKind::Relative
        } else {
            ImportKind::External
        },
        confidence: Confidence::CERTAIN,
    }
}

#[cfg(test)]
mod tests {
    use super::append_astro;
    use crate::extraction::{Confidence, ExtractionResult, FileFacts};

    fn result() -> ExtractionResult {
        ExtractionResult {
            facts: FileFacts {
                path: "src/pages/findings/[slug].astro".into(),
                language: "astro".into(),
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
    fn extracts_used_components_local_scripts_and_frontmatter() {
        let mut result = result();
        append_astro(
            &mut result,
            "---\nimport Finding from '../../layouts/Finding.astro';\nimport Copy from '../../scripts/citation-copy.ts';\nconst unused = 'Fake';\n---\n<Finding><Copy /></Finding>\n<script src=\"../../scripts/citation-copy.ts\"></script>\n<script>const mounted = true;</script>",
        );
        assert!(
            result
                .facts
                .imports
                .iter()
                .any(|i| i.raw.ends_with("Finding.astro")
                    && i.imported_name.as_deref() == Some("component:Finding"))
        );
        assert!(
            result
                .facts
                .imports
                .iter()
                .any(|i| i.imported_name.as_deref() == Some("script:client"))
        );
        assert!(result.facts.symbols.iter().any(|s| s.name == "mounted"));
        assert!(!result.facts.imports.iter().any(|i| i.raw == "Fake"));
    }

    #[test]
    fn no_frontmatter_or_markup_decoys_become_imports() {
        let mut result = result();
        append_astro(
            &mut result,
            "<!-- <Ghost /> -->\n<p title=\"<Unused />\">plain</p>\n{condition && <Nested />}",
        );
        assert!(result.facts.imports.is_empty());
    }

    #[test]
    fn real_fixture_uses_layout_and_client_script_with_offsets() {
        let mut result = result();
        append_astro(
            &mut result,
            "---\nimport FindingLayout from '../../layouts/FindingLayout.astro';\nimport Unused from './unused.astro';\nexport async function getStaticPaths() { return []; }\n---\n<FindingLayout>{ok && <FindingLayout />}</FindingLayout>\n<script src='../scripts/client.ts'></script>\n<script>\nconst inline = true;\n</script>",
        );
        assert!(result.facts.imports.iter().any(|item| {
            item.raw.ends_with("FindingLayout.astro")
                && item.imported_name.as_deref() == Some("component:FindingLayout")
        }));
        assert!(!result.facts.imports.iter().any(|item| {
            item.raw == "./unused.astro"
                && item
                    .imported_name
                    .as_deref()
                    .is_some_and(|name| name.starts_with("component:"))
        }));
        assert!(
            result
                .facts
                .imports
                .iter()
                .any(|item| item.raw == "../scripts/client.ts"
                    && item.imported_name.as_deref() == Some("script:client"))
        );
        let inline = result
            .facts
            .symbols
            .iter()
            .find(|symbol| symbol.name == "inline")
            .unwrap();
        assert_eq!(inline.line_start, Some(9));
    }

    #[test]
    fn script_src_requires_static_local_javascript_path() {
        let mut result = result();
        append_astro(
            &mut result,
            "<script src = \"https://example.test/app.js\"></script>\n<script src={'./computed.js'}></script>\n<script type=\"application/ld+json\">{\"x\":1}</script>\n<script src=\"./data.json\"></script>",
        );
        assert!(result.facts.imports.is_empty());
        assert!(result.facts.symbols.is_empty());
    }

    #[test]
    fn malformed_markup_reports_recovery_and_preserves_frontmatter_facts() {
        let mut result = result();
        append_astro(&mut result, "---\nconst = ;\n---\n<Card><p>ok</p></Card>");
        assert!(!result.warnings.is_empty());
        assert!(result.facts.parse_confidence.get() < 1.0);
    }
}
