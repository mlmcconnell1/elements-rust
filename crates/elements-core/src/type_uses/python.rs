//! Tree-sitter based Python type-use evidence.

use super::{Evidence, Role, Site, SourceFile, TypeAnchor, nodes};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::{Node, Parser};

#[derive(Clone, Debug, Default)]
struct Binding {
    targets: BTreeSet<String>,
    uncertain: bool,
}

#[derive(Clone, Debug)]
struct Scope {
    owner: String,
    kind: ScopeKind,
    bindings: BTreeMap<String, Binding>,
    shadowed: BTreeSet<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScopeKind {
    Module,
    Class,
    Function,
}

/// Finds explicit Python annotations and class calls resolving to `target`.
/// Source is parsed in memory and never imported or executed.
pub fn analyze(files: &[SourceFile], types: &[TypeAnchor], target: &TypeAnchor) -> Evidence {
    let declarations = declarations(types);
    let mut evidence = Evidence::default();

    for file in files {
        let mut parser = Parser::new();
        if parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .is_err()
        {
            evidence.limits.push("python_parser_unavailable".into());
            continue;
        }
        let Some(tree) = parser.parse(&file.source, None) else {
            evidence.limits.push("python_parse_failed".into());
            continue;
        };
        if tree.root_node().has_error() {
            evidence.limits.push("python_parse_error".into());
        }
        let root = tree.root_node();
        let module_scope = make_scope(root, ScopeKind::Module, file, &file.module, &[]);
        let mut scopes = vec![module_scope];
        visit(
            root,
            file,
            &mut scopes,
            &declarations,
            target,
            &mut evidence,
        );
        if nodes(root).any(|node| {
            node.kind() == "call"
                && node
                    .child_by_field_name("function")
                    .is_some_and(|function| {
                        let name = source_text(&file.source, function);
                        name == "__import__" || name == "importlib.import_module"
                    })
        }) {
            evidence
                .limits
                .push("python_dynamic_import_unresolved".into());
        }
        if nodes(root).any(|node| node.kind() == "type" && contains_string_literal(node)) {
            evidence
                .limits
                .push("python_string_annotation_unresolved".into());
        }
        evidence
            .limits
            .push("python_unannotated_uses_not_inferred".into());
    }

    evidence.sites.sort();
    evidence.sites.dedup();
    evidence.limits.sort();
    evidence.limits.dedup();
    evidence
}

fn declarations(types: &[TypeAnchor]) -> BTreeMap<String, BTreeSet<String>> {
    let mut result = BTreeMap::<String, BTreeSet<String>>::new();
    for ty in types {
        result
            .entry(ty.qualified_name.clone())
            .or_default()
            .insert(ty.id.clone());
    }
    result
}

fn make_scope(
    node: Node<'_>,
    kind: ScopeKind,
    file: &SourceFile,
    owner: &str,
    parents: &[Scope],
) -> Scope {
    let mut scope = Scope {
        owner: owner.to_owned(),
        kind,
        bindings: BTreeMap::new(),
        shadowed: BTreeSet::new(),
    };
    if kind == ScopeKind::Function
        && let Some(parameters) = node.child_by_field_name("parameters")
    {
        let mut cursor = parameters.walk();
        for parameter in parameters.named_children(&mut cursor) {
            if let Some(name) = parameter.child_by_field_name("name") {
                collect_bound_names(name, &file.source, &mut scope.shadowed);
            } else if matches!(
                parameter.kind(),
                "typed_parameter" | "list_splat_pattern" | "dictionary_splat_pattern"
            ) {
                let mut child_cursor = parameter.walk();
                for child in parameter.named_children(&mut child_cursor) {
                    if child.kind() != "type" {
                        collect_bound_names(child, &file.source, &mut scope.shadowed);
                    }
                }
            } else if parameter.kind() == "identifier" {
                scope
                    .shadowed
                    .insert(source_text(&file.source, parameter).to_owned());
            }
        }
    }
    for child in nodes(node) {
        if child.id() == node.id() {
            continue;
        }
        if matches!(child.kind(), "function_definition" | "class_definition")
            && child
                .parent()
                .is_some_and(|parent| !nested_scope_between(parent, node))
            && let Some(name) = child.child_by_field_name("name")
        {
            let name = source_text(&file.source, name);
            let shadows_import = scope.bindings.contains_key(name)
                || parents
                    .iter()
                    .filter(|parent| parent.kind != ScopeKind::Class)
                    .any(|parent| parent.bindings.contains_key(name));
            if shadows_import {
                scope.shadowed.insert(name.to_owned());
            }
        }
        if nested_scope_between(child, node) {
            continue;
        }
        match child.kind() {
            "import_statement" | "import_from_statement" => {
                add_imports(&mut scope, child, node, file);
            }
            "assignment"
            | "augmented_assignment"
            | "named_expression"
            | "for_statement"
            | "for_in_clause"
            | "as_pattern" => {
                if let Some(left) = child
                    .child_by_field_name("left")
                    .or_else(|| child.child_by_field_name("name"))
                    .or_else(|| child.child_by_field_name("alias"))
                {
                    collect_bound_names(left, &file.source, &mut scope.shadowed);
                }
            }
            _ => {}
        }
    }
    let inherited = parents
        .iter()
        .filter(|parent| parent.kind != ScopeKind::Class)
        .flat_map(|parent| parent.bindings.iter())
        .collect::<Vec<_>>();
    for (name, binding) in inherited {
        if scope.shadowed.contains(name) {
            let entry = scope.bindings.entry(name.clone()).or_default();
            entry.targets.extend(binding.targets.iter().cloned());
            entry.uncertain = true;
        }
    }
    for name in &scope.shadowed {
        if let Some(binding) = scope.bindings.get_mut(name) {
            binding.uncertain = true;
        }
    }
    scope
}

fn nested_scope_between(mut node: Node<'_>, scope: Node<'_>) -> bool {
    while node.id() != scope.id() {
        if matches!(node.kind(), "function_definition" | "class_definition") {
            return true;
        }
        let Some(parent) = node.parent() else {
            return true;
        };
        node = parent;
    }
    false
}

fn collect_bound_names(node: Node<'_>, source: &str, names: &mut BTreeSet<String>) {
    if matches!(node.kind(), "attribute" | "subscript") {
        return;
    }
    if matches!(node.kind(), "identifier" | "pattern_identifier") {
        names.insert(source_text(source, node).to_owned());
    }
    for child in node.children(&mut node.walk()) {
        if child.kind() != "attribute" {
            collect_bound_names(child, source, names);
        }
    }
}

fn add_imports(scope: &mut Scope, node: Node<'_>, scope_node: Node<'_>, file: &SourceFile) {
    let uncertain = import_is_conditional(node, scope_node);
    match node.kind() {
        "import_statement" => {
            for name_node in direct_import_names(node) {
                let (raw, alias) = import_name(name_node, file);
                let (bound, canonical) = if let Some(alias) = alias {
                    (alias, raw)
                } else {
                    let bound = raw.split('.').next().unwrap_or(&raw).to_owned();
                    (bound.clone(), bound)
                };
                insert_binding(scope, bound, canonical, uncertain);
            }
        }
        "import_from_statement" => {
            let Some(module_node) = node.child_by_field_name("module_name") else {
                return;
            };
            let module = resolve_relative_module(file, source_text(&file.source, module_node));
            for name_node in direct_import_names(node)
                .into_iter()
                .filter(|child| child.id() != module_node.id())
            {
                if name_node.kind() == "wildcard_import" {
                    insert_binding(scope, "*".into(), module.clone(), true);
                    continue;
                }
                let (name, alias) = import_name(name_node, file);
                let bound =
                    alias.unwrap_or_else(|| name.rsplit('.').next().unwrap_or(&name).to_owned());
                insert_binding(scope, bound, format!("{module}.{name}"), uncertain);
            }
        }
        _ => {}
    }
}

fn import_is_conditional(mut node: Node<'_>, scope: Node<'_>) -> bool {
    while node.id() != scope.id() {
        let Some(parent) = node.parent() else {
            return true;
        };
        if matches!(
            parent.kind(),
            "if_statement"
                | "try_statement"
                | "with_statement"
                | "for_statement"
                | "while_statement"
                | "match_statement"
        ) {
            return true;
        }
        node = parent;
    }
    false
}

fn direct_import_names(node: Node<'_>) -> Vec<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| {
            matches!(
                child.kind(),
                "aliased_import" | "dotted_name" | "wildcard_import"
            )
        })
        .collect()
}

fn import_name(node: Node<'_>, file: &SourceFile) -> (String, Option<String>) {
    if node.kind() == "aliased_import" {
        let imported = node.child_by_field_name("name").map_or_else(
            || source_text(&file.source, node).to_owned(),
            |value| source_text(&file.source, value).to_owned(),
        );
        let alias = node
            .child_by_field_name("alias")
            .map(|value| source_text(&file.source, value).to_owned());
        (imported, alias)
    } else {
        (source_text(&file.source, node).to_owned(), None)
    }
}

fn insert_binding(scope: &mut Scope, name: String, canonical: String, uncertain: bool) {
    let binding = scope.bindings.entry(name).or_default();
    binding.uncertain |= !binding.targets.is_empty();
    binding.targets.insert(canonical);
    binding.uncertain |= uncertain || binding.targets.len() > 1;
}

fn resolve_relative_module(file: &SourceFile, spelling: &str) -> String {
    let level = spelling.bytes().take_while(|byte| *byte == b'.').count();
    if level == 0 {
        return spelling.to_owned();
    }
    let base = if file.path.ends_with("/__init__.py") || file.path == "__init__.py" {
        file.module.as_str()
    } else {
        file.module
            .rsplit_once('.')
            .map_or("", |(parent, _)| parent)
    };
    let mut parts = base
        .split('.')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    for _ in 1..level {
        parts.pop();
    }
    parts.extend(spelling[level..].split('.').filter(|part| !part.is_empty()));
    parts.join(".")
}

fn visit(
    node: Node<'_>,
    file: &SourceFile,
    scopes: &mut Vec<Scope>,
    declarations: &BTreeMap<String, BTreeSet<String>>,
    target: &TypeAnchor,
    evidence: &mut Evidence,
) {
    if node.kind() == "lambda" {
        evidence
            .limits
            .push("python_lambda_body_not_analyzed".into());
        return;
    }
    if node.kind() == "class_definition" || node.kind() == "function_definition" {
        let name = node
            .child_by_field_name("name")
            .map_or("<anonymous>", |value| source_text(&file.source, value));
        let owner = format!(
            "{}.{}",
            scopes
                .last()
                .map_or(file.module.as_str(), |scope| scope.owner.as_str()),
            name
        );
        let kind = if node.kind() == "class_definition" {
            ScopeKind::Class
        } else {
            ScopeKind::Function
        };
        let scope = make_scope(node, kind, file, &owner, scopes);
        // Defaults and annotations are evaluated with the enclosing bindings.
        let previous_owner = scopes
            .last_mut()
            .map(|outer| std::mem::replace(&mut outer.owner, owner));
        if kind == ScopeKind::Function {
            emit_function_types(node, file, scopes, declarations, target, evidence);
        }
        let body = node.child_by_field_name("body");
        for child in node.children(&mut node.walk()) {
            if Some(child) != body {
                visit(child, file, scopes, declarations, target, evidence);
            }
        }
        if let (Some(outer), Some(previous_owner)) = (scopes.last_mut(), previous_owner) {
            outer.owner = previous_owner;
        }
        scopes.push(scope);
        if let Some(body) = body {
            visit(body, file, scopes, declarations, target, evidence);
        }
        scopes.pop();
        return;
    }

    if node.kind() == "assignment"
        && let Some(annotation) = node.child_by_field_name("type")
        && is_stored_attribute(node, scopes, &file.source)
    {
        emit_type(
            annotation,
            Role::Stores,
            file,
            scopes,
            declarations,
            target,
            evidence,
        );
    }
    if node.kind() == "call"
        && let Some(function) = node.child_by_field_name("function")
    {
        emit_call(function, file, scopes, declarations, target, evidence);
    }
    for child in node.children(&mut node.walk()) {
        visit(child, file, scopes, declarations, target, evidence);
    }
}

fn is_stored_attribute(assignment: Node<'_>, scopes: &[Scope], source: &str) -> bool {
    let Some(left) = assignment.child_by_field_name("left") else {
        return false;
    };
    if left.kind() == "attribute" {
        let object = left.child_by_field_name("object");
        return object.is_some_and(|node| matches!(source_text(source, node), "self" | "cls"));
    }
    scopes
        .last()
        .is_some_and(|scope| scope.kind == ScopeKind::Class)
}

fn emit_function_types(
    function: Node<'_>,
    file: &SourceFile,
    scopes: &[Scope],
    declarations: &BTreeMap<String, BTreeSet<String>>,
    target: &TypeAnchor,
    evidence: &mut Evidence,
) {
    if let Some(parameters) = function.child_by_field_name("parameters") {
        for parameter in nodes(parameters) {
            if matches!(
                parameter.kind(),
                "typed_parameter" | "typed_default_parameter"
            ) && let Some(annotation) = parameter.child_by_field_name("type")
            {
                emit_type(
                    annotation,
                    Role::Accepts,
                    file,
                    scopes,
                    declarations,
                    target,
                    evidence,
                );
            }
        }
    }
    if let Some(annotation) = function.child_by_field_name("return_type") {
        emit_type(
            annotation,
            Role::Returns,
            file,
            scopes,
            declarations,
            target,
            evidence,
        );
    }
}

fn emit_type(
    annotation: Node<'_>,
    role: Role,
    file: &SourceFile,
    scopes: &[Scope],
    declarations: &BTreeMap<String, BTreeSet<String>>,
    target: &TypeAnchor,
    evidence: &mut Evidence,
) {
    for reference in nodes(annotation) {
        if !matches!(reference.kind(), "identifier" | "dotted_name" | "attribute") {
            continue;
        }
        if reference.kind() == "identifier" && inside_reference(reference, annotation) {
            continue;
        }
        let written = source_text(&file.source, reference);
        let (confirmed, reason) = match resolve(written, file, scopes, declarations, target) {
            Resolution::Target => (true, None),
            Resolution::Uncertain(reason) => (false, Some(reason)),
            Resolution::Other => continue,
        };
        push_site(
            file,
            reference,
            scopes,
            role,
            "type_annotation",
            written,
            confirmed,
            reason,
            evidence,
        );
    }
    for string_node in nodes(annotation).filter(|node| node.kind() == "string") {
        let literal = source_text(&file.source, string_node).trim_matches(['\'', '"']);
        if !matches!(
            resolve(literal, file, scopes, declarations, target),
            Resolution::Other
        ) {
            push_site(
                file,
                string_node,
                scopes,
                role,
                "string_annotation",
                literal,
                false,
                Some("string annotation is not resolved".into()),
                evidence,
            );
        }
    }
}

fn inside_reference(mut node: Node<'_>, root: Node<'_>) -> bool {
    while node.id() != root.id() {
        let Some(parent) = node.parent() else {
            return false;
        };
        if matches!(parent.kind(), "attribute" | "dotted_name") {
            return true;
        }
        node = parent;
    }
    false
}

fn emit_call(
    function: Node<'_>,
    file: &SourceFile,
    scopes: &[Scope],
    declarations: &BTreeMap<String, BTreeSet<String>>,
    target: &TypeAnchor,
    evidence: &mut Evidence,
) {
    let Some(path) = expression_path(function, &file.source) else {
        return;
    };
    let (confirmed, reason) = match resolve(&path, file, scopes, declarations, target) {
        Resolution::Target => (true, None),
        Resolution::Uncertain(reason) => (false, Some(reason)),
        Resolution::Other => return,
    };
    push_site(
        file,
        function,
        scopes,
        Role::Constructs,
        "class_call",
        &path,
        confirmed,
        reason,
        evidence,
    );
}

fn expression_path(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "identifier" | "dotted_name" => Some(source_text(source, node).to_owned()),
        "attribute" => {
            let object = node.child_by_field_name("object")?;
            let attribute = node.child_by_field_name("attribute")?;
            Some(format!(
                "{}.{}",
                expression_path(object, source)?,
                source_text(source, attribute)
            ))
        }
        "parenthesized_expression" => expression_path(node.named_child(0)?, source),
        _ => None,
    }
}

enum Resolution {
    Target,
    Uncertain(String),
    Other,
}

fn resolve(
    spelling: &str,
    file: &SourceFile,
    scopes: &[Scope],
    declarations: &BTreeMap<String, BTreeSet<String>>,
    target: &TypeAnchor,
) -> Resolution {
    let first = spelling.split('.').next().unwrap_or(spelling);
    let mut binding = None;
    let mut shadowed = false;
    for scope in scopes.iter().rev() {
        if scope.kind == ScopeKind::Class
            && scope.kind != scopes.last().map_or(ScopeKind::Module, |last| last.kind)
        {
            continue;
        }
        if scope.shadowed.contains(first) {
            shadowed = true;
            binding = scope.bindings.get(first);
            break;
        }
        if let Some(value) = scope.bindings.get(first) {
            binding = Some(value);
            break;
        }
    }
    let canonical = if let Some(binding) = binding {
        let suffix = spelling.strip_prefix(first).unwrap_or_default();
        let candidates = binding
            .targets
            .iter()
            .map(|path| format!("{path}{suffix}"))
            .collect::<BTreeSet<_>>();
        if !candidates.contains(&target.qualified_name) {
            return Resolution::Other;
        }
        if binding.uncertain || candidates.len() > 1 || shadowed {
            return Resolution::Uncertain("import binding is shadowed or ambiguous".into());
        }
        target.qualified_name.clone()
    } else if let Some(wildcard) = scopes
        .iter()
        .rev()
        .filter(|scope| scope.kind != ScopeKind::Class)
        .find_map(|scope| scope.bindings.get("*"))
        && wildcard.targets.contains(
            target
                .qualified_name
                .rsplit_once('.')
                .map_or("", |(module, _)| module),
        )
        && spelling == target.name
    {
        return Resolution::Uncertain("type may be exposed through a wildcard import".into());
    } else if spelling == target.name {
        let local = format!("{}.{}", file.module, spelling);
        if declarations
            .get(&local)
            .is_some_and(|ids| ids.contains(&target.id))
        {
            if shadowed {
                return Resolution::Uncertain("type name is shadowed in this lexical scope".into());
            }
            local
        } else {
            return Resolution::Uncertain("same-named type has no explicit binding".into());
        }
    } else {
        if shadowed
            && (spelling == target.name || spelling.starts_with(&format!("{}.", target.name)))
        {
            return Resolution::Uncertain("type name is shadowed in this lexical scope".into());
        }
        return Resolution::Other;
    };

    if shadowed && canonical == target.qualified_name {
        Resolution::Uncertain("type name is shadowed in this lexical scope".into())
    } else if canonical == target.qualified_name
        && declarations
            .get(&canonical)
            .is_some_and(|ids| ids.len() == 1 && ids.contains(&target.id))
    {
        Resolution::Target
    } else if canonical == target.qualified_name {
        Resolution::Uncertain("declaration does not resolve to one exact identity".into())
    } else {
        Resolution::Other
    }
}

#[allow(clippy::too_many_arguments)]
fn push_site(
    file: &SourceFile,
    node: Node<'_>,
    scopes: &[Scope],
    role: Role,
    syntax: &str,
    written: &str,
    confirmed: bool,
    reason: Option<String>,
    evidence: &mut Evidence,
) {
    let position = node.start_position();
    evidence.sites.push(Site {
        path: file.path.clone(),
        line: position.row + 1,
        column: position.column + 1,
        owner: scopes
            .last()
            .map_or(file.module.as_str(), |scope| scope.owner.as_str())
            .to_owned(),
        role,
        syntax: syntax.into(),
        written: written.into(),
        confirmed,
        reason,
    });
}

fn source_text<'a>(source: &'a str, node: Node<'_>) -> &'a str {
    node.utf8_text(source.as_bytes()).unwrap_or_default()
}

fn contains_string_literal(node: Node<'_>) -> bool {
    nodes(node).any(|child| child.kind() == "string")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str, module: &str, text: &str) -> SourceFile {
        SourceFile {
            path: path.into(),
            source: text.into(),
            package: "app".into(),
            module: module.into(),
            ..SourceFile::default()
        }
    }

    fn anchor(id: &str, path: &str, module: &str) -> TypeAnchor {
        TypeAnchor {
            id: id.into(),
            path: path.into(),
            name: "Receipt".into(),
            qualified_name: format!("{module}.Receipt"),
            package: "app".into(),
            module: module.into(),
        }
    }

    #[test]
    fn tree_sitter_sites_are_role_specific_and_resolve_lexical_imports() {
        let first = anchor("el:first", "app/models/first.py", "app.models.first");
        let second = anchor("el:second", "app/models/second.py", "app.models.second");
        let files = [
            source(
                "app/models/first.py",
                "app.models.first",
                "class Receipt:\n    pass\n\ndef make():\n    return Receipt()\n",
            ),
            source(
                "app/models/second.py",
                "app.models.second",
                "class Receipt:\n    pass\n",
            ),
            source(
                "app/service.py",
                "app.service",
                "from app.models.first import Receipt as First\n\nclass Store:\n    receipt: list[First]\n\ndef forward(value: First) -> First:\n    return value\n\ndef build():\n    return First()\n\ndef shadow(First):\n    return First()\n\ndef unrelated(obj):\n    return obj.Receipt()\n\ndef local_value():\n    value: First\n\ndef café(value: First) -> First:\n    return value\n",
            ),
        ];
        let evidence = analyze(&files, &[first.clone(), second], &first);
        assert!(evidence.sites.iter().any(|site| site.role == Role::Accepts
            && site.owner.ends_with(".forward")
            && site.line == 6
            && site.column == 20));
        assert!(evidence.sites.iter().any(|site| site.role == Role::Returns
            && site.owner.ends_with(".forward")
            && site.line == 6
            && site.column == 30));
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Accepts && site.owner == "app.service.café" && site.column == 18
        }));
        assert!(evidence.sites.iter().any(|site| site.role == Role::Stores
            && site.owner.ends_with(".Store")
            && site.written == "First"));
        assert!(
            evidence
                .sites
                .iter()
                .any(|site| site.role == Role::Constructs
                    && site.owner == "app.service.build"
                    && site.confirmed
                    && site.line == 10
                    && site.column == 12)
        );
        assert!(evidence.sites.iter().any(|site| {
            site.role == Role::Constructs
                && site.path == "app/models/first.py"
                && site.owner == "app.models.first.make"
                && site.confirmed
        }));
        assert!(
            evidence
                .sites
                .iter()
                .any(|site| site.role == Role::Constructs
                    && site.owner.ends_with(".shadow")
                    && !site.confirmed)
        );
        assert!(
            evidence
                .sites
                .iter()
                .all(|site| !site.owner.ends_with(".unrelated"))
        );
        assert!(
            evidence
                .sites
                .iter()
                .all(|site| !site.owner.ends_with(".local_value") || site.role != Role::Stores)
        );
    }

    #[test]
    fn parameter_annotations_use_enclosing_bindings_and_loops_shadow_imports() {
        let target = anchor("el:first", "app/model.py", "app.model");
        let file = source(
            "app/use.py",
            "app.use",
            "from app.model import Receipt as R\ndef forward(R: R) -> R:\n    return R()\ndef loop(items):\n    for R in items:\n        R()\n",
        );
        let evidence = analyze(&[file], std::slice::from_ref(&target), &target);
        let confirmed: Vec<_> = evidence
            .sites
            .iter()
            .filter(|s| s.confirmed)
            .map(|s| (s.line, s.role))
            .collect();
        assert_eq!(confirmed, [(2, Role::Accepts), (2, Role::Returns)]);
        assert!(evidence.sites.iter().any(|s| s.line == 6 && !s.confirmed));
    }

    #[test]
    fn string_and_malformed_syntax_limits_are_visible() {
        let target = anchor("el:first", "app/models.py", "app.models");
        let file = source(
            "app/use.py",
            "app.use",
            "def use(value: \"Receipt\") -> Receipt:\n    pass\n\ndef unknown(value: Receipt):\n    pass\n\ndef dynamic():\n    __import__(\"app.models\")\n\ndef broken(:\n    pass\n",
        );
        let evidence = analyze(&[file], std::slice::from_ref(&target), &target);
        assert!(evidence.limits.contains(&"python_parse_error".into()));
        assert!(
            evidence
                .limits
                .contains(&"python_dynamic_import_unresolved".into())
        );
        assert!(
            evidence
                .limits
                .contains(&"python_string_annotation_unresolved".into())
        );
        assert!(
            evidence
                .sites
                .iter()
                .any(|site| site.syntax == "string_annotation" && !site.confirmed)
        );
        assert!(
            evidence.sites.iter().any(|site| {
                site.written == "Receipt" && !site.confirmed && site.reason.is_some()
            })
        );
    }
}
