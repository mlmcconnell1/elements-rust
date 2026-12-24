//! Static package manifest facts and local script entry points.

use std::path::Path;

use crate::extraction::{
    Confidence, ExtractionResult, ExtractionWarning, ImportFact, ImportKind, ImportScope,
    SymbolFact, SymbolKind,
};

pub(super) fn append_package(result: &mut ExtractionResult, source: &str) {
    let Ok(package) = serde_json::from_str::<serde_json::Value>(source) else {
        result.warnings.push(ExtractionWarning {
            code: "package_json_parse".into(),
            message: "package.json contains malformed JSON; package facts were skipped".into(),
            path: result.facts.path.clone(),
            line: None,
        });
        return;
    };
    let Some(object) = package.as_object() else {
        return;
    };
    result.facts.package_name = object
        .get("name")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    if object.get("type").and_then(serde_json::Value::as_str) == Some("module") {
        result.facts.module_name = Some("esm".into());
    }
    let Some(scripts) = object.get("scripts").and_then(serde_json::Value::as_object) else {
        return;
    };
    for (name, command) in scripts {
        if !valid_script_name(name) {
            continue;
        }
        result.facts.symbols.push(SymbolFact {
            name: name.clone(),
            qualified_name: format!("script:{name}"),
            kind: SymbolKind::Constant,
            exported: false,
            line_start: None,
            line_end: None,
            arity: None,
            is_async: false,
        });
        if let Some(command) = command.as_str() {
            for path in command_paths(command) {
                result.facts.imports.push(ImportFact {
                    module: None,
                    imported_name: Some(format!("script:{name}")),
                    imported_path: None,
                    is_reexport: false,
                    scope: ImportScope::Module,
                    raw: format!("./{}", path.trim_start_matches("./")),
                    resolved_path: None,
                    kind: ImportKind::Relative,
                    confidence: Confidence::CERTAIN,
                });
            }
        }
    }
}

fn command_paths(command: &str) -> Vec<String> {
    let Some(words) = tokenize(command) else {
        return Vec::new();
    };
    let Some(program) = words.first().map(String::as_str) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    let mut index = 1;
    if matches!(
        program,
        "node" | "nodejs" | "python" | "python3" | "python3.14"
    ) {
        let node = program.starts_with("node");
        let test_mode = node && words.get(index).is_some_and(|word| word == "--test");
        if node && !test_mode && words.get(index).is_some_and(|word| word.starts_with('-')) {
            return Vec::new();
        }
        if !node && words.get(index).is_some_and(|word| word.starts_with('-')) {
            return Vec::new();
        }
        if test_mode {
            index += 1;
        }
        while index < words.len() {
            let word = &words[index];
            if word.starts_with('-') {
                return Vec::new();
            }
            if is_local_path(word) {
                paths.push(word.clone());
            }
            if !test_mode {
                break;
            }
            index += 1;
        }
    } else if program == "playwright"
        || (program == "npx" && words.get(1).is_some_and(|word| word == "playwright"))
    {
        if program == "npx" {
            index += 1;
        }
        while index < words.len() {
            if let Some(value) = words[index].strip_prefix("--config=") {
                if is_local_path(value) {
                    paths.push(value.to_owned());
                }
            } else if words[index] == "--config" {
                if let Some(value) = words.get(index + 1).filter(|value| is_local_path(value)) {
                    paths.push(value.clone());
                }
                index += 1;
            }
            index += 1;
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn valid_script_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-'))
}

fn is_local_path(value: &str) -> bool {
    (value.starts_with("./") || value.starts_with("../") || !value.starts_with('/'))
        && Path::new(value).extension().is_some()
        && !value.contains("node_modules/")
        && !value.contains('*')
}

fn tokenize(command: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    for character in command.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(active) = quote {
            if active == '"' && character == '$' {
                return None;
            }
            if character == active {
                quote = None;
            } else {
                current.push(character);
            }
            continue;
        }
        match character {
            '\'' | '"' => quote = Some(character),
            ';' | '|' | '&' | '`' | '$' | '<' | '>' | '\n' | '\r' => return None,
            character if character.is_whitespace() => {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(character),
        }
    }
    if escaped || quote.is_some() {
        return None;
    }
    if !current.is_empty() {
        words.push(current);
    }
    Some(words)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extraction::FileFacts;

    fn result() -> ExtractionResult {
        ExtractionResult {
            facts: FileFacts {
                path: "package.json".into(),
                language: "web-config".into(),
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
    fn extracts_hf_site_manifest_entries_and_esm_mode() {
        let mut facts = result();
        append_package(
            &mut facts,
            r#"{"name":"hhp-findings-site","type":"module","scripts":{"build":"node scripts/build.mjs","test:ci":"playwright test --config tests/playwright.config.mjs","check:links":"python3 scripts/check-internal-links.py dist","test:negative":"node --test tests/a.test.mjs tests/b.test.mjs"}}"#,
        );
        assert_eq!(
            facts.facts.package_name.as_deref(),
            Some("hhp-findings-site")
        );
        assert_eq!(facts.facts.module_name.as_deref(), Some("esm"));
        let paths: Vec<_> = facts
            .facts
            .imports
            .iter()
            .map(|item| item.raw.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "./scripts/build.mjs",
                "./scripts/check-internal-links.py",
                "./tests/playwright.config.mjs",
                "./tests/a.test.mjs",
                "./tests/b.test.mjs"
            ]
        );
        assert!(
            facts
                .facts
                .imports
                .iter()
                .all(
                    |item| item.imported_name.as_deref() == Some("script:test:negative")
                        || item.imported_name.as_deref() == Some("script:test:ci")
                        || item.imported_name.as_deref() == Some("script:build")
                        || item.imported_name.as_deref() == Some("script:check:links")
                )
        );
        assert_eq!(facts.facts.symbols.len(), 4);
    }

    #[test]
    fn ignores_dynamic_commands_and_dependencies() {
        let mut facts = result();
        append_package(
            &mut facts,
            r#"{"scripts":{"unsafe":"node scripts/a.mjs && node scripts/b.mjs","deps":"node node_modules/tool/cli.mjs","direct":"node ./scripts/run.mjs"}}"#,
        );
        assert_eq!(facts.facts.imports.len(), 1);
        assert_eq!(facts.facts.imports[0].raw, "./scripts/run.mjs");
    }

    #[test]
    fn rejects_ambiguous_runtime_flags_and_non_playwright_npx() {
        let mut facts = result();
        append_package(
            &mut facts,
            r#"{"scripts":{"node-e":"node -e scripts/not-a-file.mjs","node-p":"node -p scripts/not-a-file.mjs","python-c":"python3 -c scripts/not-a-file.py","python-m":"python -m scripts.module","other-npx":"npx eslint --config tests/wrong.config.mjs","actual-npx":"npx playwright test --config tests/playwright.config.mjs","node-test":"node --test tests/a.test.mjs tests/b.test.mjs"}}"#,
        );
        let paths: Vec<_> = facts
            .facts
            .imports
            .iter()
            .map(|item| item.raw.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "./tests/playwright.config.mjs",
                "./tests/a.test.mjs",
                "./tests/b.test.mjs"
            ]
        );
    }

    #[test]
    fn rejects_interpolation_and_invalid_script_names() {
        let mut facts = result();
        append_package(
            &mut facts,
            r#"{"scripts":{"interpolation":"node \"$FILE\"","substitution":"node $(find scripts -name '*.mjs')","has space":"node scripts/no.mjs","has.dot":"node scripts/no.mjs","":"node scripts/no.mjs","valid-name":"node scripts/yes.mjs"}}"#,
        );
        assert_eq!(facts.facts.symbols.len(), 3);
        assert!(
            facts
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.qualified_name == "script:valid-name")
        );
        assert!(facts.facts.symbols.iter().all(|symbol| {
            !symbol.qualified_name.contains(' ') && !symbol.qualified_name.contains('.')
        }));
        assert_eq!(facts.facts.imports.len(), 1);
        assert_eq!(facts.facts.imports[0].raw, "./scripts/yes.mjs");
    }

    #[test]
    fn reports_malformed_json() {
        let mut facts = result();
        append_package(&mut facts, r#"{"scripts":{"build": }"#);
        assert_eq!(facts.facts.symbols.len(), 0);
        assert_eq!(facts.warnings.len(), 1);
        assert_eq!(facts.warnings[0].code, "package_json_parse");
        assert_eq!(facts.warnings[0].path, "package.json");
    }
}
