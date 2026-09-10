//! Conservative, deterministic extraction of Go source facts.

use std::{fs, path::Path};

use crate::extraction::{
    Confidence, ExtractionInput, ExtractionResult, ExtractionWarning, Extractor, ExtractorError,
    FileFacts, ImportFact, ImportKind, SymbolFact, SymbolKind,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct GoExtractor;

impl Extractor for GoExtractor {
    fn name(&self) -> &'static str {
        "go"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["go"]
    }

    fn detect(&self, input: ExtractionInput<'_>) -> bool {
        input
            .relative_path
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("go"))
    }

    fn extract(&self, input: ExtractionInput<'_>) -> Result<ExtractionResult, ExtractorError> {
        let path = input.relative_path.to_string_lossy().replace('\\', "/");
        let source = String::from_utf8_lossy(input.content);
        let lexical = LexicalSource::new(&source);
        let code_lines: Vec<_> = lexical.code.lines().collect();
        let import_lines: Vec<_> = lexical.comments_stripped.lines().collect();
        let package_name = parse_package(&code_lines);
        let mut warnings = Vec::new();
        if package_name.is_none() {
            warnings.push(warning(
                &path,
                "go.package_missing",
                "no package declaration found",
                None,
            ));
        }
        if !lexical.balanced_delimiters {
            warnings.push(warning(
                &path,
                "go.unbalanced_syntax",
                "source contains unbalanced delimiters",
                None,
            ));
        }

        let imports = parse_imports(
            &code_lines,
            &import_lines,
            module_name(input.repo_root).as_deref(),
        );
        let symbols = parse_symbols(&code_lines);
        let has_main = package_name.as_deref() == Some("main")
            && symbols
                .iter()
                .any(|symbol| symbol.kind == SymbolKind::Function && symbol.name == "main");
        let parse_confidence = if warnings.is_empty() {
            Confidence::CERTAIN
        } else {
            Confidence::new(0.5).expect("constant confidence is valid")
        };

        Ok(ExtractionResult {
            facts: FileFacts {
                path,
                language: "go".into(),
                package_name,
                module_name: module_name(input.repo_root),
                imports,
                symbols,
                relations: vec![],
                has_main,
                is_test: input
                    .relative_path
                    .file_name()
                    .is_some_and(|name| name.to_string_lossy().ends_with("_test.go")),
                is_generated: is_generated(input.relative_path, input.content),
                lines_of_code: count_lines(input.content),
                parse_confidence,
            },
            warnings,
        })
    }
}

fn warning(path: &str, code: &str, message: &str, line: Option<usize>) -> ExtractionWarning {
    ExtractionWarning {
        code: code.into(),
        message: message.into(),
        path: path.into(),
        line,
    }
}

fn module_name(repo_root: &Path) -> Option<String> {
    let go_mod = fs::read_to_string(repo_root.join("go.mod")).ok()?;
    go_mod.lines().find_map(|line| {
        let line = line.trim();
        line.strip_prefix("module")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .map(str::trim)
            .filter(|module| !module.is_empty())
            .map(str::to_owned)
    })
}

fn parse_package(lines: &[&str]) -> Option<String> {
    lines.iter().find_map(|line| {
        let code = line.split("//").next().unwrap_or_default().trim();
        let rest = code.strip_prefix("package ")?.trim();
        identifier(rest).map(str::to_owned)
    })
}

fn parse_imports(
    code_lines: &[&str],
    source_lines: &[&str],
    module: Option<&str>,
) -> Vec<ImportFact> {
    let mut imports = Vec::new();
    let mut block = false;
    for (code, line) in code_lines.iter().zip(source_lines) {
        let code = code.trim();
        let line = line.trim();
        if block {
            if code.starts_with(')') {
                block = false;
            } else if !line.starts_with("import")
                && let Some(raw) = quoted_value(line)
            {
                imports.push(import_fact(raw, module));
            }
        } else if let Some(rest) = code.strip_prefix("import") {
            let rest = rest.trim();
            if rest.starts_with('(') {
                block = true;
            } else if let Some(raw) = quoted_value(line.strip_prefix("import").unwrap_or_default())
            {
                imports.push(import_fact(raw, module));
            }
        }
    }
    imports
}

fn quoted_value(value: &str) -> Option<&str> {
    let start = value.find(['"', '`'])?;
    let quote = value.as_bytes()[start];
    let tail = &value[start + 1..];
    let end = tail.as_bytes().iter().position(|byte| *byte == quote)?;
    Some(&tail[..end])
}

fn import_fact(raw: &str, module: Option<&str>) -> ImportFact {
    let (kind, confidence) = if raw.starts_with('.') {
        (ImportKind::Relative, 1.0)
    } else if module.is_some_and(|module| raw == module || raw.starts_with(&format!("{module}/"))) {
        (ImportKind::Internal, 0.9)
    } else if raw.split('/').next().is_some_and(|part| part.contains('.')) {
        (ImportKind::External, 0.8)
    } else {
        (ImportKind::StandardLibrary, 1.0)
    };
    ImportFact {
        module: None,
        imported_name: None,
        imported_path: None,
        is_reexport: false,
        scope: crate::extraction::ImportScope::Module,
        raw: raw.into(),
        resolved_path: Some(raw.into()),
        kind,
        confidence: Confidence::new(confidence).expect("constant confidence is valid"),
    }
}

fn parse_symbols(lines: &[&str]) -> Vec<SymbolFact> {
    let mut symbols = Vec::new();
    let mut depth = 0usize;
    for (offset, line) in lines.iter().enumerate() {
        for statement in line.split(';') {
            let code = statement.trim();
            let package_scope = depth == 0;
            if package_scope && let Some(rest) = code.strip_prefix("func ") {
                if let Some(symbol) = parse_function(rest, offset + 1) {
                    symbols.push(symbol);
                }
            } else if package_scope && let Some(rest) = code.strip_prefix("type ") {
                if let Some(name) = identifier(rest) {
                    symbols.push(symbol(
                        name,
                        name,
                        if rest[name.len()..].trim_start().starts_with("interface") {
                            SymbolKind::Interface
                        } else {
                            SymbolKind::Type
                        },
                        offset + 1,
                        None,
                    ));
                }
            } else if package_scope {
                for (prefix, kind) in [
                    ("const ", SymbolKind::Constant),
                    ("var ", SymbolKind::Variable),
                ] {
                    if let Some(name) = code.strip_prefix(prefix).and_then(identifier) {
                        symbols.push(symbol(name, name, kind, offset + 1, None));
                    }
                }
            }
            depth = advance_brace_depth(depth, statement);
        }
    }
    let mut receiver: Option<String> = None;
    let mut struct_depth = 0usize;
    let mut package_depth = 0usize;
    for (offset, line) in lines.iter().enumerate() {
        let code = line.trim();
        if receiver.is_none() {
            if package_depth == 0
                && let Some(rest) = code.strip_prefix("type ")
                && let Some(name) = identifier(rest)
                && rest[name.len()..].trim_start().starts_with("struct")
                && code.contains('{')
            {
                struct_depth = advance_brace_depth(0, code);
                if struct_depth > 0 {
                    receiver = Some(name.into());
                }
            }
            package_depth = advance_brace_depth(package_depth, line);
            continue;
        }
        if !code.is_empty()
            && struct_depth == 1
            && let Some(name) = identifier(code)
            && !matches!(name, "struct" | "interface")
        {
            let owner = receiver.as_deref().expect("receiver is present");
            symbols.push(symbol(
                name,
                &format!("{owner}.{name}"),
                SymbolKind::Field,
                offset + 1,
                None,
            ));
        }
        struct_depth = advance_brace_depth(struct_depth, line);
        package_depth = advance_brace_depth(package_depth, line);
        if struct_depth == 0 {
            receiver = None;
        }
    }
    symbols
}

fn parse_function(rest: &str, line: usize) -> Option<SymbolFact> {
    let (receiver, signature) = if rest.starts_with('(') {
        let end = rest.find(')')?;
        let receiver = receiver_type(&rest[1..end]);
        (receiver, rest[end + 1..].trim_start())
    } else {
        (None, rest)
    };
    let name = identifier(signature)?;
    let params_start = signature[name.len()..].find('(')? + name.len();
    let params_end = signature[params_start + 1..].find(')')? + params_start + 1;
    let arity = parameter_count(&signature[params_start + 1..params_end]);
    let qualified = receiver
        .as_ref()
        .map_or_else(|| name.to_owned(), |receiver| format!("{receiver}.{name}"));
    Some(symbol(
        name,
        &qualified,
        if receiver.is_some() {
            SymbolKind::Method
        } else {
            SymbolKind::Function
        },
        line,
        Some(arity),
    ))
}

fn receiver_type(receiver: &str) -> Option<String> {
    let candidate = receiver.split_whitespace().last()?.trim_start_matches('*');
    identifier(candidate).map(str::to_owned)
}

fn parameter_count(params: &str) -> usize {
    if params.trim().is_empty() {
        0
    } else {
        params.split(',').count()
    }
}

fn symbol(
    name: &str,
    qualified_name: &str,
    kind: SymbolKind,
    line: usize,
    arity: Option<usize>,
) -> SymbolFact {
    SymbolFact {
        name: name.into(),
        qualified_name: qualified_name.into(),
        kind,
        exported: name.chars().next().is_some_and(char::is_uppercase),
        line_start: Some(line),
        line_end: Some(line),
        arity,
        is_async: false,
    }
}

fn identifier(value: &str) -> Option<&str> {
    let end = value
        .char_indices()
        .take_while(|(index, character)| {
            character.is_alphanumeric()
                || *character == '_'
                || (*index == 0 && character.is_alphabetic())
        })
        .last()
        .map_or(0, |(index, character)| index + character.len_utf8());
    (end > 0).then(|| &value[..end])
}

fn is_generated(path: &Path, content: &[u8]) -> bool {
    if path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().ends_with("_generated.go"))
    {
        return true;
    }
    let header = &content[..content.len().min(2048)];
    header
        .windows(b"DO NOT EDIT".len())
        .any(|window| window == b"DO NOT EDIT")
        || header
            .windows(b"Code generated".len())
            .any(|window| window == b"Code generated")
}

fn count_lines(content: &[u8]) -> usize {
    usize::from(!content.is_empty())
        + content
            .iter()
            .fold(0, |count, byte| count + usize::from(*byte == b'\n'))
}

fn advance_brace_depth(depth: usize, line: &str) -> usize {
    line.chars()
        .fold(depth, |depth, character| match character {
            '{' => depth + 1,
            '}' => depth.saturating_sub(1),
            _ => depth,
        })
}

struct LexicalSource {
    code: String,
    comments_stripped: String,
    balanced_delimiters: bool,
}

impl LexicalSource {
    #[allow(clippy::too_many_lines)]
    fn new(source: &str) -> Self {
        let mut code = String::with_capacity(source.len());
        let mut comments_stripped = String::with_capacity(source.len());
        let mut chars = source.chars().peekable();
        let mut stack = Vec::new();
        let mut balanced = true;
        while let Some(character) = chars.next() {
            match character {
                '/' if chars.peek() == Some(&'/') => {
                    chars.next();
                    code.push(' ');
                    comments_stripped.push(' ');
                    for comment in chars.by_ref() {
                        if comment == '\n' {
                            code.push('\n');
                            comments_stripped.push('\n');
                            break;
                        }
                        code.push(' ');
                        comments_stripped.push(' ');
                    }
                }
                '/' if chars.peek() == Some(&'*') => {
                    chars.next();
                    code.push(' ');
                    comments_stripped.push(' ');
                    let mut previous = '\0';
                    let mut closed = false;
                    for comment in chars.by_ref() {
                        if comment == '\n' {
                            code.push('\n');
                            comments_stripped.push('\n');
                        } else {
                            code.push(' ');
                            comments_stripped.push(' ');
                        }
                        if previous == '*' && comment == '/' {
                            closed = true;
                            break;
                        }
                        previous = comment;
                    }
                    balanced &= closed;
                }
                quote @ ('"' | '\'') => {
                    code.push(' ');
                    comments_stripped.push(quote);
                    let mut escaped = false;
                    let mut closed = false;
                    for literal in chars.by_ref() {
                        if literal == '\n' {
                            code.push('\n');
                        } else {
                            code.push(' ');
                        }
                        comments_stripped.push(literal);
                        if escaped {
                            escaped = false;
                        } else if literal == '\\' {
                            escaped = true;
                        } else if literal == quote {
                            closed = true;
                            break;
                        }
                    }
                    balanced &= closed;
                }
                '`' => {
                    code.push(' ');
                    comments_stripped.push('`');
                    let mut closed = false;
                    for literal in chars.by_ref() {
                        if literal == '\n' {
                            code.push('\n');
                        } else {
                            code.push(' ');
                        }
                        comments_stripped.push(literal);
                        if literal == '`' {
                            closed = true;
                            break;
                        }
                    }
                    balanced &= closed;
                }
                delimiter @ ('(' | '[' | '{') => {
                    stack.push(delimiter);
                    code.push(delimiter);
                    comments_stripped.push(delimiter);
                }
                delimiter @ (')' | ']' | '}') => {
                    let expected = match delimiter {
                        ')' => '(',
                        ']' => '[',
                        '}' => '{',
                        _ => unreachable!(),
                    };
                    if stack.pop() != Some(expected) {
                        balanced = false;
                    }
                    code.push(delimiter);
                    comments_stripped.push(delimiter);
                }
                _ => {
                    code.push(character);
                    comments_stripped.push(character);
                }
            }
        }
        balanced &= stack.is_empty();
        Self {
            code,
            comments_stripped,
            balanced_delimiters: balanced,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use tempfile::TempDir;

    use super::*;

    fn extract(root: &Path, path: &str, source: &[u8]) -> ExtractionResult {
        GoExtractor
            .extract(ExtractionInput {
                repo_root: root,
                relative_path: Path::new(path),
                content: source,
                test_paths: None,
            })
            .expect("extract Go facts")
    }

    #[test]
    fn extracts_complete_file_facts_and_stable_symbols() {
        let root = TempDir::new().expect("temp repo");
        fs::write(
            root.path().join("go.mod"),
            "module example.com/project\n\ngo 1.25\n",
        )
        .expect("go.mod");
        let source = br#"package main
import (
 "fmt"
 alias "example.com/project/pkg/log"
 _ "example.net/driver"
)
const Version = "1"
var debug bool
type Runner interface { Run() error }
type Service struct{}
func (s *Service) Start(name string, retries int) {}
func main() { fmt.Println(Version) }
"#;
        let result = extract(root.path(), "cmd/tool/main.go", source);

        assert_eq!(result.facts.package_name.as_deref(), Some("main"));
        assert_eq!(
            result.facts.module_name.as_deref(),
            Some("example.com/project")
        );
        assert_eq!(result.facts.imports.len(), 3);
        assert_eq!(result.facts.imports[0].kind, ImportKind::StandardLibrary);
        assert_eq!(result.facts.imports[1].kind, ImportKind::Internal);
        assert_eq!(result.facts.imports[2].kind, ImportKind::External);
        assert!(result.facts.has_main);
        assert!(
            !result
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.qualified_name == "Service.main")
        );
        assert_eq!(result.facts.parse_confidence, Confidence::CERTAIN);
        assert!(result.warnings.is_empty());
        let method = result
            .facts
            .symbols
            .iter()
            .find(|symbol| symbol.name == "Start")
            .expect("method");
        assert_eq!(method.qualified_name, "Service.Start");
        assert_eq!(method.arity, Some(2));
        assert!(method.exported);
    }

    #[test]
    fn identifies_tests_generated_files_and_loc() {
        let root = TempDir::new().expect("temp repo");
        let result = extract(
            root.path(),
            "pkg/code_generated_test.go",
            b"// Code generated; DO NOT EDIT.\npackage pkg\n",
        );
        assert!(result.facts.is_test);
        assert!(result.facts.is_generated);
        assert_eq!(result.facts.lines_of_code, 3);
    }

    #[test]
    fn preserves_partial_facts_with_warning_and_reduced_confidence() {
        let root = TempDir::new().expect("temp repo");
        let result = extract(
            root.path(),
            "broken.go",
            b"package broken\nfunc Useful() {\n",
        );
        assert_eq!(result.facts.package_name.as_deref(), Some("broken"));
        assert!(
            result
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.name == "Useful")
        );
        assert!((result.facts.parse_confidence.get() - 0.5).abs() < f64::EPSILON);
        assert_eq!(result.warnings[0].code, "go.unbalanced_syntax");
    }

    #[test]
    fn missing_package_is_a_conservative_parse_warning() {
        let root = TempDir::new().expect("temp repo");
        let result = extract(root.path(), "empty.go", b"");
        assert_eq!(result.facts.lines_of_code, 0);
        assert_eq!(result.warnings[0].code, "go.package_missing");
    }

    #[test]
    fn normalizes_pointer_receivers_and_extracts_named_struct_fields() {
        let root = TempDir::new().expect("temp repo");
        let result = extract(root.path(), "graph.go", b"package graph\ntype Graph struct {\n Exported int\n hidden bool\n}\nfunc (g *Graph) Add(v int) {}\n");
        for qualified in ["Graph.Exported", "Graph.hidden", "Graph.Add"] {
            assert!(
                result
                    .facts
                    .symbols
                    .iter()
                    .any(|symbol| symbol.qualified_name == qualified),
                "missing {qualified}"
            );
        }
    }

    #[test]
    fn ignores_function_locals_and_declaration_like_comments_and_literals() {
        let root = TempDir::new().expect("temp repo");
        let result = extract(
            root.path(),
            "scope.go",
            br"package scope
// var commented int
var Package int
var Text = `
var raw int
`
func F() {
    var local int
    const nested = 1
    _ = func() { var closure int; _ = closure }
}
type Item struct {
    Before int
    Nested struct {
        Hidden int
    }
    After int
}
func Local() { type Local struct { Secret int }; _ = Local{} }
func (i Item) Method() {}
",
        );
        let names: Vec<_> = result
            .facts
            .symbols
            .iter()
            .map(|symbol| symbol.name.as_str())
            .collect();
        assert!(names.contains(&"Package"));
        assert!(names.contains(&"F"));
        assert!(names.contains(&"Item"));
        assert!(names.contains(&"Before"));
        assert!(names.contains(&"Nested"));
        assert!(names.contains(&"After"));
        assert!(names.contains(&"Method"));
        for local in [
            "commented",
            "raw",
            "local",
            "nested",
            "closure",
            "Hidden",
            "Secret",
        ] {
            assert!(!names.contains(&local), "unexpected local symbol {local}");
        }
    }

    #[test]
    fn ignores_delimiters_in_literals_and_comments_but_detects_real_mismatch() {
        let root = TempDir::new().expect("temp repo");
        for source in [
            br#"package p
var S = "["
var R = '['
// {
/* } ] ) */
func F() {}
"# as &[u8],
            br#"package p
var R = `[{("` // delimiters are literal
"#,
            b"package p\nvar S = \"escaped \\\" ]\"\n" as &[u8],
        ] {
            let result = extract(root.path(), "valid.go", source);
            assert!(
                result
                    .warnings
                    .iter()
                    .all(|warning| warning.code != "go.unbalanced_syntax")
            );
        }
        let result = extract(
            root.path(),
            "broken.go",
            b"package p\nfunc F() {\n// }\nvar S = \"}\"\n",
        );
        assert!(
            result
                .warnings
                .iter()
                .any(|warning| warning.code == "go.unbalanced_syntax")
        );
        for source in [
            b"package p\nvar S = \"unterminated\n" as &[u8],
            b"package p\n/* unterminated comment\n" as &[u8],
            b"package p\nvar R = `unterminated\n" as &[u8],
        ] {
            let result = extract(root.path(), "malformed.go", source);
            assert!(
                result
                    .warnings
                    .iter()
                    .any(|warning| warning.code == "go.unbalanced_syntax")
            );
        }
    }

    #[test]
    fn ignores_import_like_text_in_comments_and_literals() {
        let root = TempDir::new().expect("temp repo");
        let result = extract(
            root.path(),
            "imports.go",
            br#"package p
// import "fake/comment"
var text = `import "fake/raw"`
import "real/package"
"#,
        );
        assert_eq!(result.facts.imports.len(), 1);
        assert_eq!(result.facts.imports[0].raw, "real/package");
    }

    #[test]
    fn extracts_multiple_package_declarations_on_one_line() {
        let root = TempDir::new().expect("temp repo");
        let result = extract(
            root.path(),
            "decls.go",
            b"package p\nvar First int; const Second = 2\n",
        );
        assert!(
            result
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.name == "First")
        );
        assert!(
            result
                .facts
                .symbols
                .iter()
                .any(|symbol| symbol.name == "Second")
        );
    }
}
