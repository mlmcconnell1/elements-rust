use crate::extraction::{
    Confidence, ExtractionResult, ExtractionWarning, ImportFact, ImportKind, ImportScope,
};

pub(super) fn append_css(result: &mut ExtractionResult, source: &str, line_offset: usize) {
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_css::LANGUAGE.into())
        .is_err()
    {
        return;
    }
    let Some(tree) = parser.parse(source, None) else {
        return;
    };
    let mut pending = vec![tree.root_node()];
    while let Some(node) = pending.pop() {
        if node.kind() == "import_statement" {
            if let Some(path) = imported_path(node, source) {
                result.facts.imports.push(ImportFact {
                    module: Some(path.clone()),
                    imported_name: Some("style:import".into()),
                    imported_path: None,
                    is_reexport: false,
                    scope: ImportScope::Module,
                    raw: path,
                    resolved_path: None,
                    kind: ImportKind::Relative,
                    confidence: Confidence::CERTAIN,
                });
            }
        } else if node.is_error() {
            let raw = source.get(node.byte_range()).unwrap_or_default();
            if raw.trim_start().starts_with("@import") {
                result.warnings.push(ExtractionWarning {
                    code: "css_import_parse_error".into(),
                    message: "malformed CSS @import; import fact was omitted".into(),
                    path: result.facts.path.clone(),
                    line: Some(node.start_position().row + line_offset + 1),
                });
            }
        }
        let mut cursor = node.walk();
        pending.extend(
            node.named_children(&mut cursor)
                .collect::<Vec<_>>()
                .into_iter()
                .rev(),
        );
    }
}

fn imported_path(statement: tree_sitter::Node<'_>, source: &str) -> Option<String> {
    let mut cursor = statement.walk();
    let value = statement.named_children(&mut cursor).next()?;
    let path = match value.kind() {
        "string_value" => source
            .get(value.byte_range())?
            .trim()
            .trim_matches(['\'', '"']),
        "call_expression" => {
            let mut call_cursor = value.walk();
            let mut function_name = None;
            let mut arguments = None;
            for child in value.named_children(&mut call_cursor) {
                match child.kind() {
                    "function_name" => function_name = Some(source.get(child.byte_range())?),
                    "arguments" => arguments = Some(child),
                    _ => {}
                }
            }
            if !function_name?.eq_ignore_ascii_case("url") {
                return None;
            }
            let arguments = arguments?;
            let mut argument_cursor = arguments.walk();
            let argument = arguments.named_children(&mut argument_cursor).next()?;
            if !matches!(argument.kind(), "string_value" | "plain_value") {
                return None;
            }
            source
                .get(argument.byte_range())?
                .trim()
                .trim_matches(['\'', '"'])
        }
        _ => return None,
    };
    if path.is_empty() || path.starts_with('/') || path.contains(['\\', ':']) {
        return None;
    }
    Some(if path.starts_with("./") || path.starts_with("../") {
        path.to_owned()
    } else {
        format!("./{path}")
    })
}

#[cfg(test)]
mod tests {
    use super::append_css;
    use crate::extraction::{Confidence, ExtractionResult, FileFacts};

    fn result(language: &str) -> ExtractionResult {
        ExtractionResult {
            facts: FileFacts {
                path: "src/styles/site.css".into(),
                language: language.into(),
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
    fn extracts_only_local_import_statements() {
        let mut facts = result("css");
        append_css(
            &mut facts,
            r#"/* @import './comment.css'; */
@import "./quoted.css";
@import url('../url.css') screen;
@import url(https://example.test/remote.css);
@import "base.css";
@import image-set('./decoy.css');
@import url(var(--theme-file));
@import "/root.css";
.x { content: "@import './string.css'"; }
"#,
            0,
        );
        let imports = facts.facts.imports;
        assert_eq!(
            imports
                .iter()
                .map(|fact| fact.raw.as_str())
                .collect::<Vec<_>>(),
            ["./quoted.css", "../url.css", "./base.css"]
        );
        assert!(
            imports
                .iter()
                .all(|fact| fact.imported_name.as_deref() == Some("style:import"))
        );
    }

    #[test]
    fn handles_cycles_and_astro_style_blocks() {
        let mut standalone = result("css");
        append_css(
            &mut standalone,
            "@import './cycle.css'; @import './cycle.css';",
            0,
        );
        assert_eq!(standalone.facts.imports.len(), 2);

        let mut astro = result("astro");
        super::super::astro::append_astro(
            &mut astro,
            "---\n---\n<style is:global>\n@import '../styles/site.css';\n@import url(\"./local.css\");\n</style>",
        );
        assert_eq!(
            astro
                .facts
                .imports
                .iter()
                .map(|fact| fact.raw.as_str())
                .collect::<Vec<_>>(),
            ["../styles/site.css", "./local.css"]
        );
    }

    #[test]
    fn reports_malformed_import_at_original_astro_line() {
        let mut facts = result("astro");
        append_css(
            &mut facts,
            "@import url(\"./broken.css\"\nbody { color: red; }",
            12,
        );
        assert!(facts.warnings.iter().any(|warning| {
            warning.code == "css_import_parse_error" && warning.line == Some(13)
        }));
    }
}
