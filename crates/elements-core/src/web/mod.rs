//! Discovery and dispatch for web source files.

use std::path::Path;

use crate::extraction::{
    Confidence, ExtractionInput, ExtractionResult, Extractor, ExtractorError, FileFacts,
};

mod astro;
mod css;
mod package;
mod routes;
mod script;

pub(crate) fn source_language(path: &Path) -> Option<&'static str> {
    match path.extension()?.to_str()? {
        "js" | "mjs" | "cjs" => Some("javascript"),
        "ts" => Some("typescript"),
        "astro" => Some("astro"),
        "css" => Some("css"),
        "json"
            if matches!(
                path.file_name()?.to_str()?,
                "package.json" | "tsconfig.json"
            ) =>
        {
            Some("web-config")
        }
        _ => None,
    }
}

/// Extracts JavaScript, TypeScript, Astro, CSS, and web project configuration.
pub struct WebExtractor {
    language: &'static str,
}

impl WebExtractor {
    #[must_use]
    pub const fn new(language: &'static str) -> Self {
        Self { language }
    }
}

impl Extractor for WebExtractor {
    fn name(&self) -> &'static str {
        self.language
    }

    fn extensions(&self) -> &'static [&'static str] {
        match self.language {
            "javascript" => &["js", "mjs", "cjs"],
            "typescript" => &["ts"],
            "astro" => &["astro"],
            "css" => &["css"],
            "web-config" => &["json"],
            _ => &[],
        }
    }

    fn accepts_path(&self, path: &Path) -> bool {
        source_language(path) == Some(self.language)
    }

    fn detect(&self, input: ExtractionInput<'_>) -> bool {
        self.accepts_path(input.relative_path)
    }

    fn extract(&self, input: ExtractionInput<'_>) -> Result<ExtractionResult, ExtractorError> {
        let source = std::str::from_utf8(input.content).map_err(|error| ExtractorError {
            message: format!("web source is not UTF-8: {error}"),
        })?;
        let mut result = empty_result(input.relative_path, source, self.language);
        match self.language {
            "typescript" | "javascript" => {
                script::append_script(&mut result, source, self.language == "typescript", 0);
            }
            "astro" => astro::append_astro(&mut result, source),
            "css" => css::append_css(&mut result, source, 0),
            "web-config" if input.relative_path.ends_with("package.json") => {
                package::append_package(&mut result, source);
            }
            _ => {}
        }
        if matches!(self.language, "javascript" | "typescript" | "astro") {
            routes::append_routes(&mut result);
        }
        distinguish_duplicates(&mut result);
        Ok(result)
    }
}

fn distinguish_duplicates(result: &mut ExtractionResult) {
    let mut counts = std::collections::BTreeMap::new();
    for symbol in &mut result.facts.symbols {
        let count = counts.entry(symbol.qualified_name.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            symbol.qualified_name = format!("{}#{count}", symbol.qualified_name);
        }
    }
}

fn empty_result(path: &Path, source: &str, language: &str) -> ExtractionResult {
    let path = path.to_string_lossy().replace('\\', "/");
    let is_test = is_test_path(Path::new(&path));
    ExtractionResult {
        facts: FileFacts {
            path,
            language: language.into(),
            package_name: None,
            module_name: None,
            imports: Vec::new(),
            symbols: Vec::new(),
            relations: Vec::new(),
            has_main: false,
            is_test,
            is_generated: false,
            lines_of_code: source.lines().count(),
            parse_confidence: Confidence::CERTAIN,
        },
        warnings: Vec::new(),
    }
}

fn is_test_path(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(
            component.as_os_str().to_str(),
            Some("test" | "tests" | "__tests__" | "spec" | "specs")
        )
    }) || path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.ends_with(".test.js")
                || name.ends_with(".test.ts")
                || name.ends_with(".spec.js")
                || name.ends_with(".spec.ts")
        })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use crate::extraction::{ExtractionInput, Extractor};

    use super::WebExtractor;

    #[test]
    fn bindings_stay_canonical_and_unique() {
        let result = WebExtractor::new("typescript").extract(ExtractionInput {
            relative_path: Path::new("src/module.ts"),
            repo_root: Path::new("."),
            content: b"const {a, ...rest} = obj; export const load = async x => x; function run(){} function run(){}",
            test_paths: None,
        }).unwrap();
        let symbols = result.facts.symbols;
        assert_eq!(symbols.len(), 3);
        assert!(symbols[0].exported && symbols[0].is_async);
        assert_eq!(symbols[0].arity, Some(1));
        assert_eq!(symbols[2].qualified_name, "run#2");
    }

    #[test]
    fn dispatches_web_sources_and_only_the_two_project_json_files() {
        for (language, paths) in [
            (
                "javascript",
                ["src/main.js", "src/main.mjs", "src/main.cjs"].as_slice(),
            ),
            (
                "typescript",
                ["src/main.ts", "src/types.json.ts", "src/schema.xml.ts"].as_slice(),
            ),
            ("astro", ["src/component.astro"].as_slice()),
            ("css", ["src/site.css"].as_slice()),
            ("web-config", ["package.json", "tsconfig.json"].as_slice()),
        ] {
            let extractor = WebExtractor::new(language);
            for path in paths {
                let input = ExtractionInput {
                    repo_root: Path::new("."),
                    relative_path: Path::new(path),
                    content: b"export const item = 1;",
                    test_paths: None,
                };
                assert!(extractor.detect(input), "{path}");
                extractor.extract(input).expect("extract selected input");
            }
        }

        for path in ["data/other.json", "src/ignored.jsx"] {
            let input = ExtractionInput {
                repo_root: Path::new("."),
                relative_path: Path::new(path),
                content: b"{}",
                test_paths: None,
            };
            assert!(!WebExtractor::new("web-config").detect(input), "{path}");
        }
    }
}
