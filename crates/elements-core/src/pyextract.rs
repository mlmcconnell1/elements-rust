//! Conservative deterministic Python source extraction.
use crate::extraction::{
    Confidence, ExtractionInput, ExtractionResult, ExtractionWarning, Extractor, ExtractorError,
    FileFacts, ImportFact, ImportKind, ImportScope, SymbolFact, SymbolKind,
};
use std::{collections::BTreeSet, path::Path};

#[derive(Clone, Copy, Debug, Default)]
pub struct PythonExtractor;
impl Extractor for PythonExtractor {
    fn name(&self) -> &'static str {
        "python"
    }
    fn extensions(&self) -> &'static [&'static str] {
        &["py"]
    }
    fn detect(&self, i: ExtractionInput<'_>) -> bool {
        i.relative_path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("py"))
    }
    fn extract(&self, i: ExtractionInput<'_>) -> Result<ExtractionResult, ExtractorError> {
        let path = norm(i.relative_path);
        let src = String::from_utf8_lossy(i.content);
        let module = module_name(i.repo_root, i.relative_path);
        let mut warnings = Vec::new();
        let imports = imports(i.repo_root, i.relative_path, &module, &src, &mut warnings);
        let symbols = symbols(&module, &src);
        let confidence = if warnings.is_empty() {
            Confidence::CERTAIN
        } else {
            Confidence::new(0.5).expect("valid")
        };
        Ok(ExtractionResult {
            facts: FileFacts {
                path,
                language: "python".into(),
                package_name: module
                    .split('.')
                    .next()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned),
                module_name: Some(module),
                imports,
                symbols,
                relations: vec![],
                has_main: i
                    .relative_path
                    .file_name()
                    .is_some_and(|n| n == "__main__.py")
                    || src
                        .lines()
                        .any(|l| l.contains("__name__") && l.contains("__main__")),
                is_test: is_test(i.relative_path),
                is_generated: is_generated(i.relative_path, i.content),
                lines_of_code: if i.content.is_empty() {
                    0
                } else {
                    i.content.split(|byte| *byte == b'\n').count()
                },
                parse_confidence: confidence,
            },
            warnings,
        })
    }
}
fn norm(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}
fn module_name(root: &Path, p: &Path) -> String {
    let p = if root.join("src").is_dir() {
        p.strip_prefix("src").unwrap_or(p)
    } else {
        p
    };
    let mut v = p
        .iter()
        .map(|x| x.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if let Some(x) = v.last_mut() {
        *x = x.strip_suffix(".py").unwrap_or(x).into();
    }
    if v.last().is_some_and(|x| x == "__init__") {
        v.pop();
    }
    v.join(".")
}
fn imports(
    root: &Path,
    path: &Path,
    module: &str,
    src: &str,
    w: &mut Vec<ExtractionWarning>,
) -> Vec<ImportFact> {
    let mut out = Vec::new();
    let explicit_exports = explicit_exports(src);
    let mut lexical_scopes = Vec::new();
    for statement in logical_statements(path, src, w) {
        lexical_scopes.retain(|indent| statement.indent > *indent);
        let scope = if lexical_scopes.is_empty() {
            ImportScope::Module
        } else {
            ImportScope::Local
        };
        for code in statement.code.split(';').map(str::trim) {
            if let Some(names) = code.strip_prefix("import ") {
                for raw in comma_separated(names) {
                    if let Some(raw) = raw.split_whitespace().next() {
                        out.push(import(
                            root,
                            path,
                            module,
                            raw,
                            None,
                            false,
                            scope,
                            statement.line,
                            w,
                        ));
                    }
                }
            } else if let Some(rest) = code.strip_prefix("from ") {
                let Some((raw, names)) = rest.split_once(" import ") else {
                    w.push(import_syntax_warning(path, statement.line));
                    continue;
                };
                let raw = raw.trim();
                if raw.is_empty() {
                    w.push(import_syntax_warning(path, statement.line));
                } else {
                    for name in comma_separated(names) {
                        if let Some((name, binding)) = imported_binding(name)
                            && name != "*"
                        {
                            out.push(import(
                                root,
                                path,
                                module,
                                raw,
                                Some(name),
                                explicit_exports.contains(binding),
                                scope,
                                statement.line,
                                w,
                            ));
                        }
                    }
                }
            }
        }
        let code = statement.code.trim_start();
        if (code.starts_with("def ")
            || code.starts_with("async def ")
            || code.starts_with("class "))
            && code.trim_end().ends_with(':')
        {
            lexical_scopes.push(statement.indent);
        }
    }
    out
}

#[derive(Debug, Eq, PartialEq)]
struct LogicalStatement {
    code: String,
    line: usize,
    indent: usize,
}

fn logical_statements(
    path: &Path,
    src: &str,
    warnings: &mut Vec<ExtractionWarning>,
) -> Vec<LogicalStatement> {
    let chars = src.chars().collect::<Vec<_>>();
    let mut statements = Vec::new();
    let mut code = String::new();
    let mut delimiters = Vec::new();
    let mut line = 1;
    let mut statement_line = 1;
    let mut quote = None;
    let mut triple = false;
    let mut escaped = false;
    let mut comment = false;
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if comment {
            if ch == '\n' {
                comment = false;
            } else {
                i += 1;
                continue;
            }
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if triple
                && ch == q
                && chars.get(i + 1) == Some(&q)
                && chars.get(i + 2) == Some(&q)
            {
                quote = None;
                triple = false;
                i += 3;
                continue;
            } else if !triple && ch == q {
                quote = None;
            }
            if ch == '\n' {
                line += 1;
                code.push(' ');
            }
            i += 1;
            continue;
        }
        if ch == '#' {
            comment = true;
            i += 1;
            continue;
        }
        if ch == '\'' || ch == '"' {
            remove_string_prefix(&mut code);
            quote = Some(ch);
            triple = chars.get(i + 1) == Some(&ch) && chars.get(i + 2) == Some(&ch);
            i += if triple { 3 } else { 1 };
            code.push(' ');
            continue;
        }
        match ch {
            '(' | '[' | '{' => delimiters.push(ch),
            ')' | ']' | '}' => {
                let expected = match ch {
                    ')' => '(',
                    ']' => '[',
                    '}' => '{',
                    _ => unreachable!(),
                };
                if delimiters.pop() != Some(expected) {
                    warnings.push(warning(&norm(path)));
                    delimiters.clear();
                }
            }
            '\n' => {
                let continued = code.trim_end().ends_with('\\');
                if continued {
                    code.truncate(code.trim_end().len() - 1);
                }
                if delimiters.is_empty() && !continued {
                    push_statement(&mut statements, &mut code, statement_line);
                    statement_line = line + 1;
                } else {
                    code.push(' ');
                }
                line += 1;
                i += 1;
                continue;
            }
            _ => {}
        }
        code.push(ch);
        i += 1;
    }
    push_statement(&mut statements, &mut code, statement_line);
    if quote.is_some() || !delimiters.is_empty() {
        warnings.push(warning(&norm(path)));
    }
    statements
}

fn remove_string_prefix(code: &mut String) {
    let prefix_len = code
        .chars()
        .rev()
        .take_while(|ch| matches!(ch.to_ascii_lowercase(), 'r' | 'u' | 'b' | 'f'))
        .count()
        .min(3);
    let start = code.len().saturating_sub(prefix_len);
    if prefix_len > 0
        && code[..start]
            .chars()
            .next_back()
            .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
    {
        code.truncate(start);
    }
}

fn push_statement(out: &mut Vec<LogicalStatement>, code: &mut String, line: usize) {
    let trimmed = code.trim();
    if !trimmed.is_empty() {
        let indent = code
            .chars()
            .take_while(|ch| matches!(ch, ' ' | '\t'))
            .count();
        out.push(LogicalStatement {
            code: trimmed.to_owned(),
            line,
            indent,
        });
    }
    code.clear();
}

fn comma_separated(names: &str) -> impl Iterator<Item = &str> {
    names
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

fn imported_binding(name: &str) -> Option<(&str, &str)> {
    let mut parts = name.split_whitespace();
    let imported = parts.next()?;
    match (parts.next(), parts.next(), parts.next()) {
        (Some("as"), Some(binding), None) => Some((imported, binding)),
        (None, None, None) => Some((imported, imported)),
        _ => None,
    }
}

fn explicit_exports(src: &str) -> BTreeSet<String> {
    let Some((_, tail)) = src.split_once("__all__") else {
        return BTreeSet::new();
    };
    let Some(start) = tail.find('[') else {
        return BTreeSet::new();
    };
    let tail = &tail[start + 1..];
    let Some(end) = tail.find(']') else {
        return BTreeSet::new();
    };
    let mut exports = BTreeSet::new();
    let mut chars = tail[..end].chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '\'' && ch != '"' {
            continue;
        }
        let mut name = String::new();
        for next in chars.by_ref() {
            if next == ch {
                break;
            }
            name.push(next);
        }
        if !name.is_empty() {
            exports.insert(name);
        }
    }
    exports
}

fn import_syntax_warning(path: &Path, line: usize) -> ExtractionWarning {
    ExtractionWarning {
        code: "python.import_unsupported".into(),
        message: "unsupported Python import statement syntax".into(),
        path: norm(path),
        line: Some(line),
    }
}
#[allow(clippy::too_many_arguments)] // import resolution keeps all source evidence explicit
fn import(
    root: &Path,
    path: &Path,
    module: &str,
    raw: &str,
    imported_name: Option<&str>,
    explicit_reexport: bool,
    scope: ImportScope,
    line: usize,
    w: &mut Vec<ExtractionWarning>,
) -> ImportFact {
    let is_package_init = path.file_name().is_some_and(|name| name == "__init__.py");
    let absolute = resolve(module, raw, is_package_init);
    let resolved = module_file(root, &absolute);
    let imported_path =
        imported_name.and_then(|name| module_file(root, &format!("{absolute}.{name}")));
    let (kind, c) = if raw.starts_with('.') && resolved.is_none() {
        w.push(ExtractionWarning {
            code: "python.import_unresolved".into(),
            message: format!("could not resolve relative import {raw:?}"),
            path: norm(path),
            line: Some(line),
        });
        (ImportKind::Unresolved, 0.4)
    } else if raw.starts_with('.') {
        (ImportKind::Relative, 0.9)
    } else if resolved.is_some() {
        (ImportKind::Internal, 0.9)
    } else if is_stdlib(absolute.split('.').next().unwrap_or("")) {
        (ImportKind::StandardLibrary, 1.0)
    } else {
        (ImportKind::External, 0.7)
    };
    ImportFact {
        module: imported_name.map(|_| raw.to_owned()),
        imported_name: imported_name.map(str::to_owned),
        imported_path,
        is_reexport: is_package_init && explicit_reexport,
        scope,
        raw: raw.to_owned(),
        resolved_path: resolved,
        kind,
        confidence: Confidence::new(c).expect("valid"),
    }
}
fn resolve(module: &str, raw: &str, is_package_init: bool) -> String {
    let dots = raw.chars().take_while(|c| *c == '.').count();
    if dots == 0 {
        return raw.into();
    }
    let mut v = module.split('.').collect::<Vec<_>>();
    if !is_package_init {
        v.pop();
    }
    for _ in 1..dots {
        v.pop();
    }
    let tail = raw.trim_start_matches('.');
    if !tail.is_empty() {
        v.extend(tail.split('.'));
    }
    v.join(".")
}
fn module_file(root: &Path, module: &str) -> Option<String> {
    if module.is_empty() {
        return None;
    }
    let rel = module.replace('.', "/");
    for base in [root.join("src"), root.to_path_buf()] {
        for suffix in [format!("{rel}.py"), format!("{rel}/__init__.py")] {
            let p = base.join(suffix);
            if p.is_file() {
                return p.strip_prefix(root).ok().map(norm);
            }
        }
    }
    None
}
fn symbols(module: &str, src: &str) -> Vec<SymbolFact> {
    let mut out = Vec::new();
    let mut class: Option<(String, usize)> = None;
    for (n, line) in src.lines().enumerate() {
        let indent = line.len() - line.trim_start().len();
        let t = line.trim();
        if let Some((owner, owner_indent)) = &class {
            if !t.is_empty() && indent <= *owner_indent {
                class = None;
            } else if let Some(rest) = t
                .strip_prefix("async def ")
                .or_else(|| t.strip_prefix("def "))
                && let Some(name) = ident(rest)
            {
                out.push(member_symbol(
                    module,
                    owner,
                    name,
                    SymbolKind::Method,
                    n + 1,
                    Some(arity(rest)),
                    t.starts_with("async "),
                ));
                continue;
            } else if let Some((left, _)) = t.split_once('=') {
                let name = left.split(':').next().unwrap_or("").trim();
                if ident(name) == Some(name) {
                    out.push(member_symbol(
                        module,
                        owner,
                        name,
                        SymbolKind::Field,
                        n + 1,
                        None,
                        false,
                    ));
                    continue;
                }
            }
        }
        if indent != 0 {
            continue;
        }
        let (async_, rest) = if let Some(x) = t.strip_prefix("async def ") {
            (true, x)
        } else if let Some(x) = t.strip_prefix("def ") {
            (false, x)
        } else {
            (false, "")
        };
        if !rest.is_empty() {
            if let Some(name) = ident(rest) {
                out.push(symbol(
                    module,
                    name,
                    SymbolKind::Function,
                    n + 1,
                    Some(arity(rest)),
                    async_,
                ));
            }
        } else if let Some(x) = t.strip_prefix("class ") {
            if let Some(name) = ident(x) {
                out.push(symbol(module, name, SymbolKind::Class, n + 1, None, false));
                class = Some((name.into(), indent));
            }
        } else if let Some((left, _)) = t.split_once('=') {
            let name = left.split(':').next().unwrap_or("").trim();
            if ident(name) == Some(name) {
                let kind = if name.chars().all(|c| !c.is_alphabetic() || c.is_uppercase()) {
                    SymbolKind::Constant
                } else {
                    SymbolKind::Variable
                };
                out.push(symbol(module, name, kind, n + 1, None, false));
            }
        }
    }
    out
}
fn member_symbol(
    module: &str,
    owner: &str,
    name: &str,
    kind: SymbolKind,
    line: usize,
    arity: Option<usize>,
    is_async: bool,
) -> SymbolFact {
    let prefix = if module.is_empty() {
        owner.into()
    } else {
        format!("{module}.{owner}")
    };
    SymbolFact {
        name: name.into(),
        qualified_name: format!("{prefix}.{name}"),
        kind,
        exported: !name.starts_with('_'),
        line_start: Some(line),
        line_end: Some(line),
        arity,
        is_async,
    }
}
fn symbol(
    m: &str,
    n: &str,
    k: SymbolKind,
    line: usize,
    arity: Option<usize>,
    is_async: bool,
) -> SymbolFact {
    SymbolFact {
        name: n.into(),
        qualified_name: if m.is_empty() {
            n.into()
        } else {
            format!("{m}.{n}")
        },
        kind: k,
        exported: !n.starts_with('_'),
        line_start: Some(line),
        line_end: Some(line),
        arity,
        is_async,
    }
}
fn ident(s: &str) -> Option<&str> {
    let end = s
        .char_indices()
        .take_while(|(i, c)| c.is_alphanumeric() || *c == '_' || (*i == 0 && c.is_alphabetic()))
        .last()
        .map_or(0, |(i, c)| i + c.len_utf8());
    (end > 0).then(|| &s[..end])
}
fn arity(s: &str) -> usize {
    let Some(a) = s.find('(') else { return 0 };
    let Some(b) = s[a + 1..].find(')') else {
        return 0;
    };
    let x = &s[a + 1..a + 1 + b];
    if x.trim().is_empty() {
        0
    } else {
        x.split(',')
            .filter(|p| !matches!(p.trim(), "self" | "cls") && !p.trim().starts_with('*'))
            .count()
    }
}
fn warning(p: &str) -> ExtractionWarning {
    ExtractionWarning {
        code: "python.parse_partial".into(),
        message: "source contains unbalanced delimiters".into(),
        path: p.into(),
        line: None,
    }
}
fn is_test(p: &Path) -> bool {
    let p = norm(p);
    p.starts_with("tests/")
        || p.contains("/tests/")
        || p.rsplit('/').next().is_some_and(|n| n.starts_with("test_"))
}
fn is_generated(p: &Path, c: &[u8]) -> bool {
    p.file_name()
        .is_some_and(|n| n.to_string_lossy().contains("_generated.py"))
        || String::from_utf8_lossy(&c[..c.len().min(2048)])
            .to_ascii_lowercase()
            .contains("generated")
}
fn is_stdlib(n: &str) -> bool {
    matches!(
        n,
        "abc"
            | "argparse"
            | "asyncio"
            | "collections"
            | "dataclasses"
            | "datetime"
            | "functools"
            | "io"
            | "itertools"
            | "json"
            | "logging"
            | "math"
            | "os"
            | "pathlib"
            | "re"
            | "sys"
            | "typing"
            | "unittest"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;
    fn run(root: &Path, p: &str, s: &[u8]) -> ExtractionResult {
        PythonExtractor
            .extract(ExtractionInput {
                repo_root: root,
                relative_path: Path::new(p),
                content: s,
                test_paths: None,
            })
            .unwrap()
    }
    #[test]
    fn complete_facts() {
        let r = TempDir::new().unwrap();
        fs::create_dir_all(r.path().join("app")).unwrap();
        fs::write(r.path().join("app/__init__.py"), "").unwrap();
        fs::write(r.path().join("app/util.py"), "VALUE=1\n").unwrap();
        let x=run(r.path(),"app/main.py",b"import os\nfrom . import util\nclass Service:\n pass\nasync def run(value, *, quiet=False):\n return value\nif __name__ == '__main__':\n run(1)\n");
        assert_eq!(x.facts.module_name.as_deref(), Some("app.main"));
        assert_eq!(x.facts.imports[0].kind, ImportKind::StandardLibrary);
        assert_eq!(x.facts.imports[1].kind, ImportKind::Relative);
        assert!(x.facts.has_main);
        assert_eq!(x.facts.symbols.len(), 2);
        assert_eq!(x.facts.symbols[1].arity, Some(2));
    }
    #[test]
    fn conservative_broken_test() {
        let r = TempDir::new().unwrap();
        let x = run(
            r.path(),
            "tests/test_bad_generated.py",
            b"# generated file\nfrom ..missing import x\ndef broken(\n",
        );
        assert!(x.facts.is_test && x.facts.is_generated);
        assert_eq!(x.facts.parse_confidence, Confidence::new(0.5).unwrap());
        assert_eq!(x.warnings.len(), 2);
    }
    #[test]
    fn extracts_class_methods_and_fields_with_qualified_identity() {
        let r = TempDir::new().unwrap();
        let x = run(r.path(), "app/service.py", b"class Service:\n    version = 1\n    async def run(self, value):\n        return value\n");
        let field = x
            .facts
            .symbols
            .iter()
            .find(|symbol| symbol.qualified_name == "app.service.Service.version")
            .unwrap();
        assert_eq!(field.kind, SymbolKind::Field);
        let method = x
            .facts
            .symbols
            .iter()
            .find(|symbol| symbol.qualified_name == "app.service.Service.run")
            .unwrap();
        assert_eq!(method.kind, SymbolKind::Method);
        assert_eq!(method.arity, Some(1));
        assert!(method.is_async);
    }

    #[test]
    fn imports_only_executable_statements() {
        let repo = TempDir::new().unwrap();
        fs::create_dir_all(repo.path().join("app")).unwrap();
        fs::write(repo.path().join("app/__init__.py"), "").unwrap();
        fs::write(repo.path().join("app/current.py"), "").unwrap();
        fs::write(repo.path().join("app/util.py"), "").unwrap();
        fs::write(repo.path().join("app/other.py"), "").unwrap();
        let source = br#""""Usage:
    from app import current
    import app.current
"""
# import ignored.comment
EXAMPLE = "from app import ignored"
def documented():
    '''import app.current'''
    return "import app.current"
import os, json as codec
from . import util as helper
from .other import (
    first,
    second as renamed,
)
"#;

        let result = run(repo.path(), "app/current.py", source);
        let raw = result
            .facts
            .imports
            .iter()
            .map(|fact| fact.raw.as_str())
            .collect::<Vec<_>>();
        assert_eq!(raw, ["os", "json", ".", ".other", ".other"]);
        let selected = result
            .facts
            .imports
            .iter()
            .filter_map(|fact| fact.imported_name.as_deref())
            .collect::<Vec<_>>();
        assert_eq!(selected, ["util", "first", "second"]);
        assert_eq!(
            result.facts.imports[2].imported_path.as_deref(),
            Some("app/util.py")
        );
        assert!(
            result
                .facts
                .imports
                .iter()
                .all(|fact| fact.resolved_path.as_deref() != Some("app/current.py"))
        );
        assert!(result.warnings.is_empty());
    }

    #[test]
    fn executable_self_import_is_retained() {
        let repo = TempDir::new().unwrap();
        fs::create_dir_all(repo.path().join("app")).unwrap();
        fs::write(repo.path().join("app/__init__.py"), "").unwrap();
        fs::write(repo.path().join("app/current.py"), "import app.current\n").unwrap();

        let result = run(repo.path(), "app/current.py", b"import app.current\n");
        assert_eq!(result.facts.imports.len(), 1);
        assert_eq!(
            result.facts.imports[0].resolved_path.as_deref(),
            Some("app/current.py")
        );
        assert_eq!(result.facts.imports[0].kind, ImportKind::Internal);
    }

    #[test]
    fn distinguishes_module_and_function_or_class_local_imports() {
        let repo = TempDir::new().unwrap();
        let result = run(
            repo.path(),
            "app/current.py",
            b"import os\nif True:\n    import json\ndef load():\n    import pathlib\nclass Factory:\n    import logging\n",
        );

        assert_eq!(
            result
                .facts
                .imports
                .iter()
                .map(|fact| fact.scope)
                .collect::<Vec<_>>(),
            [
                ImportScope::Module,
                ImportScope::Module,
                ImportScope::Local,
                ImportScope::Local
            ]
        );
    }

    #[test]
    fn malformed_import_has_deterministic_warning() {
        let repo = TempDir::new().unwrap();
        let result = run(repo.path(), "bad.py", b"from package nope\n");
        assert!(result.facts.imports.is_empty());
        assert_eq!(result.warnings.len(), 1);
        assert_eq!(result.warnings[0].code, "python.import_unsupported");
        assert_eq!(result.warnings[0].line, Some(1));
    }

    #[test]
    fn from_import_keeps_facade_selected_name_and_submodule_target() {
        let repo = TempDir::new().unwrap();
        fs::create_dir_all(repo.path().join("package/module")).unwrap();
        fs::write(repo.path().join("package/__init__.py"), "").unwrap();
        fs::write(repo.path().join("package/submodule.py"), "").unwrap();
        fs::write(repo.path().join("package/module/__init__.py"), "").unwrap();

        let result = run(
            repo.path(),
            "consumer.py",
            b"from package.module import symbol\nfrom package import submodule\n",
        );
        assert_eq!(result.facts.imports.len(), 2);
        assert_eq!(
            result.facts.imports[0].module.as_deref(),
            Some("package.module")
        );
        assert_eq!(
            result.facts.imports[0].imported_name.as_deref(),
            Some("symbol")
        );
        assert_eq!(
            result.facts.imports[0].resolved_path.as_deref(),
            Some("package/module/__init__.py")
        );
        assert_eq!(result.facts.imports[0].imported_path, None);
        assert_eq!(
            result.facts.imports[1].resolved_path.as_deref(),
            Some("package/__init__.py")
        );
        assert_eq!(
            result.facts.imports[1].imported_path.as_deref(),
            Some("package/submodule.py")
        );
    }
}
